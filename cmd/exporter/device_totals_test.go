package main

import (
	"maps"
	"math/rand/v2"
	"testing"
	"time"

	"github.com/adaricorp/tc-cpumap/bpf"
)

// deviceTest counts devices directly in the totals, and prints them after each
// read.
type deviceTest struct {
	*deviceTotals
	now scrape
}

func newDeviceTest(limit, maxReplaced int) *deviceTest {
	d := &deviceTest{
		newDeviceTotals(&testVlanOffset),
		scrape{1, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)},
	}
	d.limit, d.maxReplaced = limit, maxReplaced
	return d
}

func testMac(vlanID, device int) uint64 {
	return 0x02<<40 | uint64(vlanID)<<24 | uint64(device)
}

// count adds upload for a device, in VLAN 0 if its address has no class.
func (d *deviceTest) count(key bpf.BpfIn6Addr, vlanID, device int, bytes uint64) {
	addr := &trackedAddr{mac: testMac(vlanID, device)}
	if vlanID != 0 {
		addr.class = uint32(testVlanOffset) + uint32(vlanID)
	}
	d.add(key, addr, []slotGrowth{{traffic: traffic{txBytes: bytes}, mac: addr.mac}}, d.now)
}

// print ends a read and returns the printed upload of each device.
func (d *deviceTest) print() (rows map[uint64]uint64, hidden int) {
	d.finish(d.now)
	rows = map[uint64]uint64{}
	hidden = d.deviceTotals.print(d.now, func(device deviceKey, value traffic) {
		rows[device.mac] = value.txBytes
	})
	d.now = scrape{d.now.number + 1, d.now.time.Add(30 * time.Second)}
	return rows, hidden
}

func TestMoreDevicesThanTheLimit(t *testing.T) {
	d := newDeviceTest(4, 1000)
	key := entry("10.1.1.5").key
	check := func(want map[uint64]uint64, wantHidden int) {
		t.Helper()
		if got, hidden := d.print(); !maps.Equal(got, want) || hidden != wantHidden {
			t.Errorf("got %v and %d hidden, want %v and %d", got, hidden, want, wantHidden)
		}
	}

	// VLAN 1 has the most bytes and would use all rows
	for device := range 4 {
		d.count(key, 1, device, uint64(1000+device))
	}
	d.count(key, 2, 1, 50)
	check(map[uint64]uint64{testMac(1, 3): 0, testMac(1, 2): 0, testMac(2, 1): 0}, 2)

	// A device that gets a row starts at the total it had before. What it counted
	// while it was hidden does not look like a burst.
	d.now.time = d.now.time.Add(30 * time.Second)
	d.count(key, 1, 0, 5000)
	check(map[uint64]uint64{testMac(1, 0): 1000, testMac(1, 3): 1003, testMac(2, 1): 50}, 2)
}

// A sender makes up 1000 hardware addresses for every scrape, each with more
// bytes than all before.
func TestFloodOfMadeUpHardwareAddresses(t *testing.T) {
	const limit, maxReplaced, reads = 200, 3, 100
	random := rand.New(rand.NewPCG(1, 1))
	anyAddr := func() (key bpf.BpfIn6Addr) {
		for i := range key.In6U.U6Addr8 {
			key.In6U.U6Addr8[i] = byte(random.Uint32())
		}
		key.In6U.U6Addr8[0] = 0x20
		return key
	}

	for name, test := range map[string]struct {
		vlans int // the source addresses are in VLANs 1 to vlans, or not in any
		addr  func() bpf.BpfIn6Addr
		full  bool // whether it fills all rows
	}{
		"from one address":          {1, func() bpf.BpfIn6Addr { return entry("10.1.1.5").key }, false},
		"from any address":          {0, anyAddr, false},
		"from addresses of 2 VLANs": {2, anyAddr, true},
	} {
		t.Run(name, func(t *testing.T) {
			d := newDeviceTest(limit, maxReplaced)
			ever := map[uint64]bool{}
			for read := range reads {
				// One real device with few bytes in each of 50 other VLANs
				for vlanID := 11; vlanID <= 60; vlanID++ {
					d.count(anyAddr(), vlanID, 1, 1)
				}
				if read == 0 {
					d.print()
				}
				for i := range 1000 {
					vlanID := min(test.vlans, 1+i%2)
					d.count(anyAddr(), vlanID, read*1000+i, uint64(60+read))
				}
				// A real one with many bytes
				d.count(anyAddr(), 1, 1_000_000, 10_000)
				if len(d.devices) > 4*limit {
					t.Fatalf("read %d: remembers %d devices", read, len(d.devices))
				}
				got, hidden := d.print()

				if _, exists := got[testMac(1, 1_000_000)]; !exists {
					t.Fatalf("read %d: the device with the most bytes has no row", read)
				}
				small := 0
				for vlanID := 11; vlanID <= 60; vlanID++ {
					if _, exists := got[testMac(vlanID, 1)]; exists {
						small++
					}
				}
				if !test.full && small != 50 || small < 50-maxReplaced*(read+1) {
					t.Fatalf("read %d: %d of the 50 devices in other VLANs have a row", read, small)
				}
				if (len(got) == limit) != test.full || hidden < 1000-limit {
					t.Fatalf("read %d: got %d rows and %d hidden", read, len(got), hidden)
				}
				if len(d.devices) > 2*limit {
					t.Fatalf("read %d: remembers %d devices after it", read, len(d.devices))
				}
				for mac := range got {
					ever[mac] = true
				}
			}
			// Prometheus keeps every row it has seen for hours
			if most := limit + maxReplaced*reads; len(ever) > most {
				t.Errorf("printed %d different devices, want at most %d", len(ever), most)
			}
		})
	}
}

// As many devices get a row as the limits allow, and no more than allowed lose
// theirs.
func TestRandomChoiceOfRows(t *testing.T) {
	const limit, maxReplaced = 30, 2
	random := rand.New(rand.NewPCG(1, 3))
	d := newDeviceTest(limit, maxReplaced)
	key := entry("10.1.1.5").key

	before := map[uint64]uint64{}
	for read := range 2000 {
		d.now.time = d.now.time.Add(time.Duration(random.IntN(20)) * time.Minute)
		for range random.IntN(40) {
			d.count(key, 1+random.IntN(5), random.IntN(60), random.Uint64N(1000))
		}
		now := d.now
		got, _ := d.print()

		rows, active, lost := map[uint16]int{}, map[uint16]int{}, 0
		for device, total := range d.devices {
			_, isPrinted := got[device.mac]
			_, wasPrinted := before[device.mac]
			if isPrinted {
				rows[device.vlanID]++
			}
			if isPrinted || total.active(now) {
				active[device.vlanID]++
				if wasPrinted && !isPrinted {
					lost++
				}
			}
		}
		most := 0
		for vlanID, devices := range active {
			most += min(devices, limit/2)
			if rows[vlanID] > limit/2 {
				t.Fatalf("read %d: VLAN %d has %d rows", read, vlanID, rows[vlanID])
			}
		}
		if want := min(most, limit); len(got) != want {
			t.Fatalf("read %d: got %d rows, want %d", read, len(got), want)
		}
		if lost > maxReplaced {
			t.Fatalf("read %d: %d devices lost their row", read, lost)
		}
		before = got
	}
}
