package main

import (
	"cmp"
	"slices"
	"time"

	"github.com/adaricorp/tc-cpumap/bpf"
)

const (
	// How long to remember an address that has left the map, and a device that
	// counts nothing
	rememberedFor = 48 * time.Hour
	// How long to print a device that counts nothing
	idlePrinted = time.Hour
	// Most devices to print for one address, besides the one that has it now. A
	// sender can make up a new hardware address for every packet.
	maxFormerOwners = 4
	// Most addresses of one map to remember. The map holds half as many. The rest
	// is for those that have left it, and for those that a failed read missed.
	//
	// Rows stay until they have shown everything. A sender that makes up source
	// and hardware addresses can fill this limit with 5 rows for each address. A
	// scrape can then take longer than the 10 seconds that Prometheus waits by
	// default, and all metrics are missing while that goes on.
	maxTrackedAddrs = 2 * bpf.MaxTrackedIps
)

// trackedMap turns the counters of a traffic map, which start again when an
// address leaves the map and returns, into growth since the last read.
//
// Growth is too low if an address leaves and returns between two reads and has
// then counted more than before.
type trackedMap struct {
	addrs map[bpf.BpfIn6Addr]*trackedAddr
	limit int

	lastComplete uint64 // number of the last scrape that read the whole map
	// Whether an address that is not in addrs is new to the map. If not, its
	// counts can be of any age, so they are not growth.
	knowsAll bool

	// Reused by every observe
	slots  []trackedSlot
	growth []slotGrowth
}

type trackedAddr struct {
	lastSeen scrape
	slots    []trackedSlot // of the CPUs that have seen it, in order

	// Only for local addresses:

	mac uint64 // of the device that has the address, 0 if none has sent from it
	// The last TC handle that was not 0. It gives the VLAN of the device.
	class         uint32
	classLastSeen uint64
	rows          []addressRow
}

type trackedSlot struct {
	traffic
	mac uint64
	cpu int
}

// slotGrowth is what one CPU has counted for an address since the last read.
type slotGrowth struct {
	traffic
	mac      uint64
	tcHandle uint32
	lastSeen uint64
	// Whether the address has sent a packet through this CPU since the last
	// read. Otherwise mac can be of a device that had the address before.
	sent bool
}

func (t traffic) minus(other traffic) traffic {
	return traffic{
		rxBytes:   t.rxBytes - other.rxBytes,
		rxPackets: t.rxPackets - other.rxPackets,
		txBytes:   t.txBytes - other.txBytes,
		txPackets: t.txPackets - other.txPackets,
	}
}

// wentDown reports whether any count is lower than it was.
func (t traffic) wentDown(before traffic) bool {
	return t.rxBytes < before.rxBytes ||
		t.rxPackets < before.rxPackets ||
		t.txBytes < before.txBytes ||
		t.txPackets < before.txPackets
}

func (t traffic) rx() traffic {
	return traffic{rxBytes: t.rxBytes, rxPackets: t.rxPackets}
}

func (t traffic) tx() traffic {
	return traffic{txBytes: t.txBytes, txPackets: t.txPackets}
}

func newTrackedMap() *trackedMap {
	return &trackedMap{
		addrs: map[bpf.BpfIn6Addr]*trackedAddr{},
		limit: maxTrackedAddrs,
	}
}

// holds reports whether something is still in the map, by the number of the last
// scrape that found it there. Only a read of the whole map shows what has left.
func (m *trackedMap) holds(lastSeen uint64) bool {
	return lastSeen >= m.lastComplete
}

// observe returns an address and what each CPU that has seen it counted since
// the last read. The growth is only valid until the next call.
func (m *trackedMap) observe(
	key bpf.BpfIn6Addr,
	vals []bpf.BpfHostCounter,
	now scrape,
) (*trackedAddr, []slotGrowth) {
	addr, exists := m.addrs[key]
	if !exists {
		addr = &trackedAddr{}
		m.addrs[key] = addr
	}
	addr.lastSeen = now

	m.slots, m.growth = m.slots[:0], m.growth[:0]
	before := addr.slots
	for cpu, val := range vals {
		var old trackedSlot
		if len(before) > 0 && before[0].cpu == cpu {
			old, before = before[0], before[1:]
		}
		if val.LastSeen == 0 {
			continue
		}
		slot := trackedSlot{countedBy(val), val.Mac, cpu}
		m.slots = append(m.slots, slot)

		// The eBPF program clears the counts when it changes the hardware address
		grown := slot.traffic
		if slot.mac == old.mac && !grown.wentDown(old.traffic) {
			grown = grown.minus(old.traffic)
		}
		sent := slot.mac != 0 && (slot.mac != old.mac || grown.tx() != traffic{})
		if !exists && !m.knowsAll {
			grown = traffic{}
		}
		m.growth = append(m.growth, slotGrowth{grown, val.Mac, val.TcHandle, val.LastSeen, sent})
	}
	addr.slots = append(addr.slots[:0], m.slots...)

	return addr, m.growth
}

// finish ends a read. complete says whether it reached the end of the map. What
// a failed read missed is part of the next one.
func (m *trackedMap) finish(complete bool, now scrape) {
	if complete {
		m.lastComplete = now.number
		m.knowsAll = true
	}

	for key, addr := range m.addrs {
		if m.holds(addr.lastSeen.number) {
			continue
		}
		addr.slots = nil // if it returns, all it has counted is growth
		remembered := addr.mac != 0 && now.time.Sub(addr.lastSeen.time) <= rememberedFor
		if !remembered && !slices.ContainsFunc(addr.rows, func(row addressRow) bool {
			return !row.finished()
		}) {
			delete(m.addrs, key)
		}
	}

	excess := len(m.addrs) - m.limit
	if excess <= 0 {
		return
	}
	keys := make([]bpf.BpfIn6Addr, 0, len(m.addrs))
	for key := range m.addrs {
		keys = append(keys, key)
	}
	slices.SortFunc(keys, func(a, b bpf.BpfIn6Addr) int {
		return cmp.Compare(m.addrs[a].lastSeen.number, m.addrs[b].lastSeen.number)
	})
	for _, key := range keys[:excess] {
		if m.holds(m.addrs[key].lastSeen.number) {
			m.knowsAll = false
		}
		delete(m.addrs, key)
	}
}

// addressRow is the row of one device in the per address metrics.
type addressRow struct {
	counter
	mac      uint64
	tcHandle uint32
	lastGrew time.Time
}

// setOwner finds out which device has an address, and the class for its VLAN.
// Only a packet that the device sends has its hardware address.
func (a *trackedAddr) setOwner(growth []slotGrowth) {
	var lastSent uint64
	for _, slot := range growth {
		if slot.sent && slot.lastSeen > lastSent {
			a.mac, lastSent = slot.mac, slot.lastSeen
		}
		if slot.tcHandle != 0 && slot.lastSeen > a.classLastSeen {
			a.class, a.classLastSeen = slot.tcHandle, slot.lastSeen
		}
	}
}

// byDevice calls fn with the growth of an address split by device. Upload belongs
// to the device whose hardware address the CPU has, as the packet itself brought
// it, unless that was 0. Download belongs to the device that has the address.
func (a *trackedAddr) byDevice(growth []slotGrowth, fn func(mac uint64, grown traffic)) {
	for _, slot := range growth {
		if slot.tx() != (traffic{}) {
			fn(cmp.Or(slot.mac, a.mac), slot.tx())
		}
		if slot.rx() != (traffic{}) {
			fn(a.mac, slot.rx())
		}
	}
}

// addToRows adds growth to the rows of an address. The first is always that of
// the device that has it.
func (a *trackedAddr) addToRows(growth []slotGrowth, tcHandle uint32, now scrape) {
	for i := range a.rows {
		row := &a.rows[i]
		if row.tcHandle != tcHandle || row.mac == 0 && a.mac != 0 {
			// With other labels it is a new row, which gets what the old one did
			// not print
			row.tcHandle, row.mac = tcHandle, cmp.Or(row.mac, a.mac)
			row.counter = counter{total: row.total.minus(row.printed)}
		}
	}

	rowOf := func(mac uint64) *addressRow {
		i := slices.IndexFunc(a.rows, func(row addressRow) bool { return row.mac == mac })
		if i < 0 {
			i = len(a.rows)
			a.rows = append(a.rows, addressRow{mac: mac, tcHandle: tcHandle})
		}
		return &a.rows[i]
	}
	rowOf(a.mac) // it has a row even if it counted nothing
	a.byDevice(growth, func(mac uint64, grown traffic) {
		row := rowOf(mac)
		row.total = row.total.plus(grown)
		row.lastGrew = now.time
	})

	slices.SortFunc(a.rows, func(x, y addressRow) int {
		if x.mac == a.mac {
			return -1
		}
		if y.mac == a.mac {
			return 1
		}
		return y.lastGrew.Compare(x.lastGrew)
	})
	kept := a.rows[:1]
	for _, row := range a.rows[1:] {
		idle := now.time.Sub(row.lastGrew) > idlePrinted
		if len(kept) <= maxFormerOwners && (!idle || !row.finished()) {
			kept = append(kept, row)
		}
	}
	if len(kept) < len(a.rows) {
		a.rows = slices.Clone(kept) // frees the others
	}
}
