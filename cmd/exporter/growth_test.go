package main

import (
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"math/rand/v2"
	"slices"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/adaricorp/tc-cpumap/bpf"
	"github.com/adaricorp/tc-cpumap/mac"
)

const testClass = 0x11065 // VLAN 101 on the first queue

var testVlanOffset = uint64(4096)

// fakeProgram counts packets the way track_traffic() in the eBPF program does,
// and can be read like its map.
type fakeProgram struct {
	cpus   int
	clock  uint64
	vals   map[bpf.BpfIn6Addr][]bpf.BpfHostCounter
	failAt int // a read fails after this many addresses, if > 0

	// What no read has seen yet, for each CPU and device. It is lost when the
	// counts are cleared.
	unread map[bpf.BpfIn6Addr][]map[uint64]traffic
	lost   map[uint64]traffic
}

func newFakeProgram(cpus int) *fakeProgram {
	return &fakeProgram{
		cpus:   cpus,
		vals:   map[bpf.BpfIn6Addr][]bpf.BpfHostCounter{},
		unread: map[bpf.BpfIn6Addr][]map[uint64]traffic{},
		lost:   map[uint64]traffic{},
	}
}

func (f *fakeProgram) read(fn addressFunc) error {
	for i, key := range sortedAddrs(f.vals) {
		if f.failAt > 0 && i == f.failAt {
			return errors.New("read failed")
		}
		fn(key, slices.Clone(f.vals[key]))
		for _, unread := range f.unread[key] {
			clear(unread)
		}
	}
	return nil
}

// sortedAddrs makes a random run the same each time.
func sortedAddrs[V any](addrs map[bpf.BpfIn6Addr]V) []bpf.BpfIn6Addr {
	return slices.SortedFunc(maps.Keys(addrs), func(a, b bpf.BpfIn6Addr) int {
		return slices.Compare(a.In6U.U6Addr8[:], b.In6U.U6Addr8[:])
	})
}

func (f *fakeProgram) lose(key bpf.BpfIn6Addr, cpu int) {
	for device, bytes := range f.unread[key][cpu] {
		f.lost[device] = f.lost[device].plus(bytes)
	}
	clear(f.unread[key][cpu])
}

// pushOut removes an address, as happens when the map is full.
func (f *fakeProgram) pushOut(key bpf.BpfIn6Addr) {
	for cpu := range f.vals[key] {
		f.lose(key, cpu)
	}
	delete(f.vals, key)
}

func (f *fakeProgram) upload(ip string, device uint64, cpu int, bytes uint64) {
	f.count(entry(ip).key, device, cpu, testClass, traffic{txBytes: bytes, txPackets: 1})
}

// download counts a packet to a device. The packet does not have the device's
// hardware address, only the test knows it.
func (f *fakeProgram) download(ip string, device uint64, cpu int, bytes uint64) {
	f.count(entry(ip).key, device, cpu, testClass, traffic{rxBytes: bytes, rxPackets: 1})
}

func (f *fakeProgram) count(
	key bpf.BpfIn6Addr,
	device uint64,
	cpu int,
	tcHandle uint32,
	packet traffic,
) {
	if _, exists := f.vals[key]; !exists {
		f.vals[key] = make([]bpf.BpfHostCounter, f.cpus)
		f.unread[key] = make([]map[uint64]traffic, f.cpus)
		for i := range f.cpus {
			f.unread[key][i] = map[uint64]traffic{}
		}
	}

	f.clock++
	val := &f.vals[key][cpu]
	if packet.txPackets != 0 && device != 0 && device != val.Mac {
		f.lose(key, cpu)
		*val = bpf.BpfHostCounter{Mac: device}
	}
	val.LastSeen, val.TcHandle = f.clock, tcHandle
	val.RxBytes += packet.rxBytes
	val.RxPackets += packet.rxPackets
	val.TxBytes += packet.txBytes
	val.TxPackets += packet.txPackets
	f.unread[key][cpu][device] = f.unread[key][cpu][device].plus(packet)
}

// growthTest scrapes an exporter with --device-traffic every 30 seconds.
type growthTest struct {
	t         *testing.T
	collector *tcCpumapCollector
	program   *fakeProgram
	now       time.Time

	rows map[string]uint64 // of the last scrape
	// What Prometheus shows as the increase of each row. The first value after a
	// scrape without the row is only a starting point.
	stored map[string]uint64
}

func newGrowthTest(t *testing.T, cpus int) *growthTest {
	g := &growthTest{
		t:       t,
		program: newFakeProgram(cpus),
		now:     time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC),
		stored:  map[string]uint64{},
	}
	g.restartExporter()
	g.scrape()
	return g
}

func (g *growthTest) restartExporter() {
	g.collector = testCollector(slog.New(slog.DiscardHandler), nil, nil)
	// The other side of the traffic is not of interest here, so both maps are the same
	g.collector.readMap = func(_ string, fn addressFunc) error { return g.program.read(fn) }
	g.collector.growth = newGrowthCounters(&testVlanOffset)
	g.collector.growth.clock = func() time.Time { return g.now }
}

func (g *growthTest) scrape() {
	g.t.Helper()
	g.now = g.now.Add(30 * time.Second)

	rows := map[string]uint64{}
	for line := range strings.Lines(gather(g.t, g.collector)) {
		if strings.HasPrefix(line, "#") {
			continue
		}
		name, text, _ := strings.Cut(strings.TrimPrefix(strings.TrimSpace(line), "tc_cpumap_"), " ")
		value, err := strconv.ParseFloat(text, 64) // 1500000 is printed as 1.5e+06
		if err != nil {
			g.t.Fatal(err)
		}
		rows[name] = uint64(value)
	}
	for name, value := range rows {
		last, exists := g.rows[name]
		if !exists {
			continue
		}
		if value < last {
			last = 0 // taken for a restart
		}
		g.stored[name] += value - last
	}
	g.rows = rows
}

// settle scrapes until all rows have shown everything.
func (g *growthTest) settle() {
	g.t.Helper()
	for range 3 {
		g.scrape()
	}
}

// sum adds up the byte counts of a metric in one direction, over the rows with
// a hardware address or over all if device is 0.
func sum(rows map[string]uint64, metric, direction string, device uint64) uint64 {
	var total uint64
	for name, value := range rows {
		if strings.HasPrefix(name, metric+"_"+direction+"_bytes") &&
			(device == 0 || strings.Contains(name, `mac="`+mac.MacAddress(device).String()+`"`)) {
			total += value
		}
	}
	return total
}

// checkStored compares what Prometheus shows for a device with what it received
// and sent.
func (g *growthTest) checkStored(device uint64, rx, tx uint64, metrics ...string) {
	g.t.Helper()
	for _, metric := range metrics {
		gotRx, gotTx := sum(g.stored, metric, "rx", device), sum(g.stored, metric, "tx", device)
		if gotRx != rx || gotTx != tx {
			g.t.Errorf("%s, device %x: got rx %d and tx %d, want %d and %d",
				metric, device, gotRx, gotTx, rx, tx)
		}
	}
}

// checkRows compares the names of the printed rx byte rows of a metric.
func (g *growthTest) checkRows(metric string, want ...string) {
	g.t.Helper()
	var got []string
	for _, name := range slices.Sorted(maps.Keys(g.rows)) {
		if labels, found := strings.CutPrefix(name, metric+"_rx_bytes_total"); found {
			got = append(got, labels)
		}
	}
	if !slices.Equal(got, want) {
		g.t.Errorf("%s: got rows\n%s\nwant\n%s", metric, strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
}

const (
	deviceMetric  = "device_traffic_local"
	addressMetric = "ip_traffic_local"
	handleMetric  = "tc_handle_traffic_local"
	asMetric      = "as_traffic_remote"
)

// A row that comes and goes shows all that it counted: it stays until then, and
// it returns at the last value that was printed.
func TestRowsThatComeAndGoShowEverything(t *testing.T) {
	for _, pause := range []time.Duration{0, 2 * time.Hour} {
		for _, otherReader := range []bool{false, true} {
			t.Run(fmt.Sprintf("pause %s, other reader %t", pause, otherReader), func(t *testing.T) {
				g := newGrowthTest(t, 2)
				for range 20 {
					g.program.upload("2001:db8::5", testMacA, 0, 40)
					g.program.download("2001:db8::5", testMacA, 1, 5000)
					g.program.download("2001:db8::6", testMacB, 1, 300) // B never sends
					if otherReader {
						gather(t, g.collector) // gets the starting value first
					}
					g.scrape()
					g.program.pushOut(entry("2001:db8::5").key)
					g.program.pushOut(entry("2001:db8::6").key)
					g.now = g.now.Add(pause)
					g.settle()
				}
				g.checkStored(0, 20*5000, 20*40, deviceMetric)
				g.checkStored(0, 20*5300, 20*40, addressMetric, handleMetric, asMetric)

				g.scrape()
				g.checkRows(addressMetric)
				g.checkRows(handleMetric)
				g.checkRows(asMetric)
				g.now = g.now.Add(time.Hour)
				g.scrape()
				g.checkRows(deviceMetric)
			})
		}
	}
}

func TestDeviceAddsUpAllAddressesOfAFamily(t *testing.T) {
	g := newGrowthTest(t, 2)
	g.program.upload("10.1.1.5", testMacA, 0, 100)
	for i, ip := range []string{"2001:db8::1", "2001:db8::2", "fd00::3"} {
		g.program.upload(ip, testMacA, i%2, 10)
		g.program.download(ip, testMacA, i%2, 1000)
	}
	// These are not addresses of a device
	for _, ip := range []string{"fe80::1", "169.254.1.1", "ff02::fb", "224.0.0.251", "::", "0.0.0.0"} {
		g.program.upload(ip, testMacA, 0, 7)
	}
	g.settle()

	ipv4 := `{family="ipv4",mac="02:00:00:00:00:01",vid="101"}`
	ipv6 := `{family="ipv6",mac="02:00:00:00:00:01",vid="101"}`
	g.checkRows(deviceMetric, ipv4, ipv6)
	for name, want := range map[string]uint64{
		"device_traffic_local_rx_bytes_total" + ipv4: 0,
		"device_traffic_local_tx_bytes_total" + ipv4: 100,
		"device_traffic_local_rx_bytes_total" + ipv6: 3000,
		"device_traffic_local_tx_bytes_total" + ipv6: 30,
	} {
		if g.rows[name] != want {
			t.Errorf("%s: got %d, want %d", name, g.rows[name], want)
		}
	}
	g.checkStored(0, 3000, 172, handleMetric)
}

// Device B gets device A's address. Later B's download is counted on the CPU that
// saw A's upload, so the newest counter still names A.
func TestAddressPassesToAnotherDevice(t *testing.T) {
	g := newGrowthTest(t, 2)
	g.program.upload("10.1.1.5", testMacA, 0, 100)
	g.program.download("10.1.1.5", testMacA, 0, 2000)
	g.scrape()

	g.program.upload("10.1.1.5", testMacA, 0, 10)
	g.program.upload("10.1.1.5", testMacB, 1, 30)
	g.program.download("10.1.1.5", testMacB, 1, 500)
	g.scrape()
	rowA := `{ip="10.1.1.5",mac="02:00:00:00:00:01",tc_handle="0x1:0x1065",tc_handle_name="vlan101"}`
	rowB := `{ip="10.1.1.5",mac="02:00:00:00:00:02",tc_handle="0x1:0x1065",tc_handle_name="vlan101"}`
	g.checkRows(addressMetric, rowA, rowB)

	// The row of A goes after an hour, but not before it has shown everything
	g.now = g.now.Add(2 * time.Hour)
	g.program.download("10.1.1.5", testMacB, 0, 7000)
	g.settle()
	g.checkRows(addressMetric, rowB)
	g.checkStored(testMacA, 2000, 110, deviceMetric, addressMetric)
	g.checkStored(testMacB, 7500, 30, deviceMetric, addressMetric)
}

func TestAddressThatNoDeviceHasSentFrom(t *testing.T) {
	g := newGrowthTest(t, 2)
	g.program.download("10.1.1.5", testMacA, 0, 100)
	g.settle()
	g.program.download("10.1.1.5", testMacA, 0, 7)
	g.scrape()
	g.checkRows(deviceMetric)
	g.checkRows(addressMetric, `{ip="10.1.1.5",mac="00:00:00:00:00:00",tc_handle="0x1:0x1065",tc_handle_name="vlan101"}`)
	if got := g.rows["unknown_device_traffic_local_rx_bytes_total"]; got != 107 {
		t.Errorf("got %d bytes to unknown devices, want 107", got)
	}

	// Its row gets the hardware address once a device sends from it
	g.program.upload("10.1.1.5", testMacA, 1, 30)
	g.settle()
	g.checkRows(addressMetric, `{ip="10.1.1.5",mac="02:00:00:00:00:01",tc_handle="0x1:0x1065",tc_handle_name="vlan101"}`)
	g.checkStored(0, 107, 30, addressMetric)
}

// A packet can have the hardware address 0. The CPU's counter then has none, and
// the address must not get a second row with the same labels.
func TestUploadWithoutAHardwareAddress(t *testing.T) {
	g := newGrowthTest(t, 2)
	g.program.upload("10.1.1.5", testMacA, 0, 100)
	g.scrape()
	g.program.upload("10.1.1.5", 0, 1, 30)
	g.settle()
	g.checkRows(addressMetric, `{ip="10.1.1.5",mac="02:00:00:00:00:01",tc_handle="0x1:0x1065",tc_handle_name="vlan101"}`)
	g.checkStored(testMacA, 0, 130, deviceMetric, addressMetric)
}

// Without a class, a device keeps the VLAN of its last one. That is not the older
// class that is still on another CPU.
func TestDeviceKeepsItsVlanWithoutAClass(t *testing.T) {
	g := newGrowthTest(t, 2)
	key := entry("10.1.1.5").key
	g.program.count(key, testMacA, 0, testClass, traffic{txBytes: 1, txPackets: 1})
	g.program.count(key, testMacA, 1, 0x21066, traffic{txBytes: 1, txPackets: 1})
	g.scrape()
	g.program.count(key, testMacA, 1, 0, traffic{txBytes: 1, txPackets: 1})
	g.scrape()
	g.checkRows(deviceMetric, `{family="ipv4",mac="02:00:00:00:00:01",vid="102"}`)
	g.checkRows(addressMetric, `{ip="10.1.1.5",mac="02:00:00:00:00:01",tc_handle="0x0:0x0",tc_handle_name=""}`)
}

func TestVlanIDOfClass(t *testing.T) {
	zero := uint64(0)
	for _, test := range []struct {
		offset *uint64
		class  uint32
		want   uint16
	}{
		{&testVlanOffset, 0x11065, 101},
		{&testVlanOffset, 0xff1ffe, 4094},
		{&testVlanOffset, 0x11fff, 0}, // 4095 is not a VLAN ID
		{&testVlanOffset, 0x11000, 0},
		{&testVlanOffset, 0x10001, 0},
		{&testVlanOffset, 0, 0},
		{&zero, 0x10065, 101},
		{nil, 0x10065, 0},
	} {
		if got := newDeviceTotals(test.offset).vlanID(test.class); got != test.want {
			t.Errorf("class %#x: got VLAN ID %d, want %d", test.class, got, test.want)
		}
	}
}

func TestExporterRestartCountsNothingTwice(t *testing.T) {
	g := newGrowthTest(t, 2)
	g.program.upload("10.1.1.5", testMacA, 0, 100)
	g.program.download("10.1.1.5", testMacA, 1, 9000)
	g.settle()

	g.program.download("10.1.1.5", testMacA, 1, 55) // nobody counts this
	g.restartExporter()
	g.scrape()
	g.checkRows(deviceMetric)
	g.program.download("10.1.1.5", testMacA, 1, 300)
	g.settle()
	g.checkStored(testMacA, 9300, 100, deviceMetric, addressMetric)
}

func TestFailedReadKeepsRows(t *testing.T) {
	g := newGrowthTest(t, 1)
	g.program.upload("10.1.1.5", testMacA, 0, 100)
	g.program.upload("10.1.1.6", testMacB, 0, 100)
	g.settle()

	g.program.upload("10.1.1.5", testMacA, 0, 11)
	g.program.upload("10.1.1.6", testMacB, 0, 22)
	g.program.failAt = 1
	g.scrape()
	g.checkStored(testMacA, 0, 111, addressMetric, deviceMetric)
	g.checkStored(testMacB, 0, 100, addressMetric, deviceMetric)
	g.checkStored(0, 0, 211, handleMetric, asMetric)

	g.program.failAt = 0
	g.scrape()
	g.checkStored(0, 0, 233, addressMetric, deviceMetric, handleMetric, asMetric)

	// Without the map there is nothing to print
	g.collector.readMap = func(string, addressFunc) error { return loadError{errors.New("test")} }
	g.scrape()
	if len(g.rows) != 0 {
		t.Errorf("got rows without a map: %v", g.rows)
	}
}

// Reads that keep failing show new addresses, but not which of the others have
// left the map. What is remembered must have a limit all the same.
func TestMemoryIsLimitedWhenReadsKeepFailing(t *testing.T) {
	g := newGrowthTest(t, 1)
	local, remote := g.collector.growth.local, g.collector.growth.remote
	local.limit, remote.limit = 40, 40

	// The failing reads do not reach this one
	g.program.upload("10.9.9.9", testMacB, 0, 1_000_000)
	g.settle()
	for i := range 1000 {
		g.program.upload(fmt.Sprintf("10.1.%d.%d", i/256, i%256), testMacA, 0, 1)
	}
	g.program.failAt = 20
	for len(g.program.vals) > 40 {
		g.scrape()
		if len(local.addrs) > 40 || len(remote.addrs) > 40 {
			t.Fatalf("got %d and %d addresses, want at most 40", len(local.addrs), len(remote.addrs))
		}
		for _, key := range sortedAddrs(g.program.vals)[:20] {
			g.program.pushOut(key) // so that the next read finds others
		}
	}
	if _, exists := local.addrs[entry("10.9.9.9").key]; exists {
		t.Fatal("the old address was not forgotten, so this tests nothing")
	}

	// Its old bytes are not taken for new ones
	g.program.failAt = 0
	g.scrape()
	g.program.upload("10.9.9.9", testMacB, 0, 5)
	g.settle()
	g.checkStored(testMacB, 0, 1_000_005, deviceMetric)
}

func TestDeviceOfAnAddressIsRememberedFor48Hours(t *testing.T) {
	g := newGrowthTest(t, 2)
	counters := g.collector.growth
	remembered := func(want int) {
		t.Helper()
		if len(counters.local.addrs) != want || len(counters.devices.devices) != want {
			t.Errorf("got %d addresses and %d devices, want %d of both",
				len(counters.local.addrs), len(counters.devices.devices), want)
		}
	}
	key := entry("10.1.1.5").key
	g.program.upload("10.1.1.5", testMacA, 0, 100)
	g.settle()
	g.program.pushOut(key)
	g.scrape()

	// It returns with download only, so nothing in the map names the device
	g.now = g.now.Add(47 * time.Hour)
	g.program.download("10.1.1.5", testMacA, 0, 5000)
	g.settle()
	g.checkStored(testMacA, 5000, 100, deviceMetric, addressMetric)

	g.program.pushOut(key)
	g.now = g.now.Add(47 * time.Hour)
	g.scrape()
	remembered(1)
	g.now = g.now.Add(time.Hour)
	g.scrape()
	remembered(0)
}

// A sender can make up a new hardware address for every packet.
func TestFloodFromOneAddressKeepsFewRowsOfTheAddress(t *testing.T) {
	g := newGrowthTest(t, 4)
	for i := range 100 {
		for cpu := range 4 {
			g.program.upload("10.1.1.5", testMac(1, 4*i+cpu), cpu, 60)
		}
		g.program.upload("10.1.1.5", testMacA, 0, uint64(100+i))
		g.scrape()
	}
	rows := g.collector.growth.local.addrs[entry("10.1.1.5").key].rows
	if len(rows) != 1+maxFormerOwners || rows[0].mac != testMacA {
		t.Errorf("got %d rows, the first of %x, want %d and first the device that has the address",
			len(rows), rows[0].mac, 1+maxFormerOwners)
	}
	for _, row := range rows[1:] {
		if row.mac < testMac(1, 4*98) {
			t.Errorf("got a row of %x, want only those of the last two scrapes", row.mac)
		}
	}
}

func TestOnlyUsedCountersAreRemembered(t *testing.T) {
	g := newGrowthTest(t, 64)
	for cpu := 60; cpu >= 4; cpu -= 8 {
		g.program.upload("10.1.1.5", testMacA, cpu, 100)
		g.scrape()
	}
	g.settle()
	g.checkStored(testMacA, 0, 800, deviceMetric)
	if got := len(g.collector.growth.local.addrs[entry("10.1.1.5").key].slots); got != 8 {
		t.Errorf("got %d counters, want 8", got)
	}
}

func TestOverlappingScrapes(t *testing.T) {
	g := newGrowthTest(t, 2)
	g.program.upload("10.1.1.5", testMacA, 0, 100)
	var wait sync.WaitGroup
	for range 8 {
		wait.Go(func() { gather(t, g.collector) })
	}
	wait.Wait()
	g.settle()
	g.checkStored(testMacA, 0, 100, deviceMetric)
}

// A long random run on 4 CPUs: 40 devices that use IPv4 and changing IPv6
// addresses, addresses that pass to other devices or are pushed out, VLANs that
// move between queues, reads that fail part-way, and quiet times of more than an
// hour.
//
// A device uses an address from its first upload on, and an address passes on at
// most once between two complete reads. Then Prometheus shows exactly the bytes
// that were sent, less those that were cleared before a read saw them.
func TestRandomRunShowsTheBytesThatWereSent(t *testing.T) {
	type use struct {
		device uint64
		vlanID int
	}
	for seed := range uint64(2) {
		random := rand.New(rand.NewPCG(seed, 1))
		g := newGrowthTest(t, 4)
		users := map[bpf.BpfIn6Addr]use{} // who uses an address now
		sent := map[uint64]traffic{}
		send := func(key bpf.BpfIn6Addr, upload bool) {
			bytes := 60 + random.Uint64N(1440)
			packet := traffic{rxBytes: bytes, rxPackets: 1}
			if upload {
				packet = traffic{txBytes: bytes, txPackets: 1}
			}
			user := users[key]
			tcHandle := uint32((1+random.IntN(4))<<16 + 4096 + user.vlanID)
			g.program.count(key, user.device, random.IntN(4), tcHandle, packet)
			sent[user.device] = sent[user.device].plus(packet)
		}

		complete := true
		for range 1000 {
			if complete {
				taken := map[bpf.BpfIn6Addr]bool{}
				for range random.IntN(4) {
					vlanID, host := 1+random.IntN(5), 1+random.IntN(30)
					ip := fmt.Sprintf("10.0.%d.%d", vlanID, host)
					if random.IntN(2) == 0 {
						ip = fmt.Sprintf("2001:db8:%d::%x", vlanID, host)
					}
					if key := entry(ip).key; !taken[key] {
						taken[key] = true
						users[key] = use{testMacA + uint64(random.IntN(40)), vlanID}
						send(key, true)
					}
				}
			}
			for _, key := range sortedAddrs(users) {
				for range random.IntN(4) {
					send(key, random.IntN(3) == 0)
				}
				if random.IntN(60) == 0 {
					g.program.pushOut(key)
					delete(users, key) // until a device takes it again
				}
			}
			if random.IntN(200) == 0 {
				g.now = g.now.Add(time.Duration(random.IntN(120)) * time.Minute)
			}
			g.program.failAt = 0
			if random.IntN(10) == 0 {
				g.program.failAt = random.IntN(len(g.program.vals) + 1)
			}
			complete = g.program.failAt == 0
			g.scrape()
		}
		g.program.failAt = 0
		g.settle()

		var all, lost traffic
		for device, bytes := range sent {
			all, lost = all.plus(bytes), lost.plus(g.program.lost[device])
			bytes = bytes.minus(g.program.lost[device])
			g.checkStored(device, bytes.rxBytes, bytes.txBytes, deviceMetric, addressMetric)
		}
		if lost.rxBytes == 0 || all.rxBytes < 10*lost.rxBytes {
			t.Errorf("sent %+v and lost %+v: the run does not test what it should", all, lost)
		}
		all = all.minus(lost)
		g.checkStored(0, all.rxBytes, all.txBytes, handleMetric, asMetric)
	}
}

// Without that order, traffic can be shown for the wrong device, but never more
// than was sent.
func TestRandomRunNeverShowsMoreThanWasSent(t *testing.T) {
	for seed := range uint64(4) {
		random := rand.New(rand.NewPCG(seed, 2))
		g := newGrowthTest(t, 3)
		var rx, tx uint64
		for range 300 {
			for range random.IntN(60) {
				ip := fmt.Sprintf("10.0.0.%d", random.IntN(8))
				if random.IntN(15) == 0 {
					g.program.pushOut(entry(ip).key)
				}
				device, cpu, bytes := testMacA+uint64(random.IntN(5)), random.IntN(3), random.Uint64N(1500)
				if random.IntN(2) == 0 {
					g.program.upload(ip, device, cpu, bytes)
					tx += bytes
				} else {
					g.program.download(ip, device, cpu, bytes)
					rx += bytes
				}
			}
			g.scrape()
		}
		g.settle()

		for _, metric := range []string{deviceMetric, addressMetric, handleMetric, asMetric} {
			gotRx, gotTx := sum(g.stored, metric, "rx", 0), sum(g.stored, metric, "tx", 0)
			if gotRx > rx || gotTx > tx || gotRx < rx/4 || gotTx < tx/4 {
				t.Errorf("%s: got rx %d and tx %d of the %d and %d sent", metric, gotRx, gotTx, rx, tx)
			}
		}
	}
}
