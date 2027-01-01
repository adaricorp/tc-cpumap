package main

import (
	"cmp"
	"net/netip"
	"slices"
	"time"

	"github.com/adaricorp/tc-cpumap/bpf"
	"github.com/adaricorp/tc-cpumap/tc"
)

const (
	// Most rows of each device metric. Hardware addresses can be made up, so
	// there has to be a limit. One VLAN ID, 0 included, gets at most half of it, so
	// that made-up hardware addresses in one VLAN leave room for 15,000 devices in
	// the others that use both address families.
	//
	// The VLAN comes from the source address of a packet, and that can be made up
	// too. A sender that uses addresses of two VLANs can fill the whole limit.
	// Devices with few bytes then lose their rows, maxReplacedRows in each scrape.
	// Where the VLAN is not known, all devices share one half, and made-up hardware
	// addresses alone are enough for this.
	maxDeviceRows = 60000
	// Most rows that one scrape takes away to make place for devices with more
	// bytes. Prometheus keeps every row it has ever seen in memory for hours. With
	// a scrape every 30 seconds, this replaces each row at most once an hour.
	maxReplacedRows = maxDeviceRows / 120

	maxVlanID = 4094
)

// deviceKey has the labels of a device row. The VLAN is not the TC class, because
// the major ID of the class changes when a VLAN moves to another queue.
type deviceKey struct {
	mac    uint64
	vlanID uint16 // 0 if not known
	family string
}

type deviceTotal struct {
	counter
	lastGrew time.Time
}

type deviceRow struct {
	deviceKey
	*deviceTotal
	keep bool // takes a place before all rows without it
}

// deviceTotals adds up the traffic of each device over all its addresses.
type deviceTotals struct {
	devices map[deviceKey]*deviceTotal
	// Bytes sent to addresses that no device has sent from. Such addresses have no
	// row, because anybody can make them up.
	unknownRxBytes uint64

	// What to subtract from the minor ID of a TC class to get its VLAN ID, nil if
	// classes do not follow VLANs
	vlanClassOffset *uint64

	limit       int // on rows. Twice as many totals are remembered.
	maxReplaced int
	forgotten   int // active devices that were forgotten since the last scrape
}

func newDeviceTotals(vlanClassOffset *uint64) *deviceTotals {
	return &deviceTotals{
		devices:         map[deviceKey]*deviceTotal{},
		vlanClassOffset: vlanClassOffset,
		limit:           maxDeviceRows,
		maxReplaced:     maxReplacedRows,
	}
}

func (d *deviceTotals) vlanID(class uint32) uint16 {
	if d.vlanClassOffset == nil {
		return 0
	}
	minor := uint64(class & tc.TC_H_MIN_MASK)
	if minor <= *d.vlanClassOffset || minor-*d.vlanClassOffset > maxVlanID {
		return 0
	}
	return uint16(minor - *d.vlanClassOffset)
}

func (d *deviceTotals) add(
	key bpf.BpfIn6Addr,
	addr *trackedAddr,
	growth []slotGrowth,
	now scrape,
) {
	// Link-local traffic is not forwarded, and no device has the others
	ip := netip.AddrFrom16(key.In6U.U6Addr8).Unmap()
	if ip.IsLinkLocalUnicast() || ip.IsMulticast() || ip.IsUnspecified() {
		return
	}

	addr.byDevice(growth, func(mac uint64, grown traffic) {
		if mac == 0 {
			d.unknownRxBytes += grown.rxBytes
			return
		}
		key := deviceKey{mac, d.vlanID(addr.class), addrFamily(key)}
		device, exists := d.devices[key]
		if !exists {
			// One read can bring a new hardware address for every CPU of every
			// address, so the limit cannot wait for its end
			if len(d.devices) >= 4*d.limit {
				d.forgetSmallest(now)
			}
			device = &deviceTotal{}
			d.devices[key] = device
		}
		device.total = device.total.plus(grown)
		device.lastGrew = now.time
	})
}

// finish ends a read.
func (d *deviceTotals) finish(now scrape) {
	for key, device := range d.devices {
		if now.time.Sub(device.lastGrew) > rememberedFor {
			delete(d.devices, key)
		}
	}
	d.forgetSmallest(now)
}

// forgetSmallest applies the limit on remembered totals. A device that is
// forgotten starts again at 0. Those that have a row stay, because the place of a
// row that is gone could be taken outside the limit on replaced rows.
func (d *deviceTotals) forgetSmallest(now scrape) {
	if len(d.devices) <= d.limit {
		return
	}
	var rows []deviceRow
	for key, device := range d.devices {
		rows = append(rows, deviceRow{key, device, device.wasPrinted(now)})
	}
	_, rest := fit(rows, 2*d.limit)
	for _, row := range rest {
		if row.active(now) {
			d.forgotten++
		}
		delete(d.devices, row.deviceKey)
	}
}

func (t *deviceTotal) active(now scrape) bool {
	return now.time.Sub(t.lastGrew) <= idlePrinted
}

// fit splits rows into those that fit a limit and the rest. The rows with the
// most bytes come first, after those to keep. A VLAN ID gets at most half.
func fit(rows []deviceRow, limit int) (fitting, rest []deviceRow) {
	slices.SortFunc(rows, func(a, b deviceRow) int {
		if a.keep != b.keep {
			if a.keep {
				return -1
			}
			return 1
		}
		return cmp.Or(
			cmp.Compare(b.total.rxBytes+b.total.txBytes, a.total.rxBytes+a.total.txBytes),
			cmp.Compare(a.mac, b.mac),
			cmp.Compare(a.vlanID, b.vlanID),
			cmp.Compare(a.family, b.family),
		)
	})
	perVlan := map[uint16]int{}
	for _, row := range rows {
		if len(fitting) < limit && perVlan[row.vlanID] < limit/2 {
			perVlan[row.vlanID]++
			fitting = append(fitting, row)
		} else {
			rest = append(rest, row)
		}
	}
	return fitting, rest
}

// chooseRows splits the devices to print into those that get a row and those
// that the limits leave out.
func (d *deviceTotals) chooseRows(rows []deviceRow, now scrape) (shown, hidden []deviceRow) {
	shown, hidden = fit(rows, d.limit)

	var losing []deviceRow
	for _, row := range hidden {
		if row.wasPrinted(now) {
			losing = append(losing, row)
		}
	}
	if len(losing) <= d.maxReplaced {
		return shown, hidden
	}

	// Only those with the fewest bytes lose their row. The others all fit, as they
	// did in the last scrape, and new devices get the places that are left.
	replaced := map[deviceKey]bool{}
	for _, row := range losing[len(losing)-d.maxReplaced:] {
		replaced[row.deviceKey] = true
	}
	for i, row := range rows {
		rows[i].keep = row.wasPrinted(now) && !replaced[row.deviceKey]
	}
	return fit(rows, d.limit)
}

// print calls fn for each device that counted traffic in the last hour, and
// returns how many of them the limits leave out.
func (d *deviceTotals) print(now scrape, fn func(device deviceKey, value traffic)) (hidden int) {
	var rows []deviceRow
	for key, device := range d.devices {
		if device.active(now) || !device.finished() {
			rows = append(rows, deviceRow{deviceKey: key, deviceTotal: device})
		}
	}

	shown, leftOut := d.chooseRows(rows, now)
	for _, row := range shown {
		fn(row.deviceKey, row.print(now))
	}
	for _, row := range leftOut {
		// What it counts without a row is no burst when it gets one
		row.printed = row.total
	}

	hidden = len(leftOut) + d.forgotten
	d.forgotten = 0
	return hidden
}
