package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"slices"
	"strings"
	"testing"

	"github.com/adaricorp/tc-cpumap/bpf"
	"github.com/adaricorp/tc-cpumap/tc"
	"github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/common/expfmt"
)

const (
	testMacA = 0x020000000001
	testMacB = 0x020000000002
)

type testEntry struct {
	key  bpf.BpfIn6Addr
	vals []bpf.BpfHostCounter
}

func entry(ip string, vals ...bpf.BpfHostCounter) testEntry {
	var key bpf.BpfIn6Addr
	key.In6U.U6Addr8 = netip.MustParseAddr(ip).As16()
	return testEntry{key, vals}
}

// testMap is a traffic map held in memory.
type testMap struct {
	entries []testEntry
	err     error // returned after all entries were read
}

func (m *testMap) read(fn addressFunc) error {
	for _, entry := range m.entries {
		fn(entry.key, slices.Clone(entry.vals))
	}
	return m.err
}

func testCollector(logger *slog.Logger, local, remote *testMap) *tcCpumapCollector {
	collector := newTcCpumapCollector(
		logger, tc.TcHandleNames{"0x1:0x1065": "vlan101"}, nil, familyAll, nil,
	)
	collector.readMap = func(path string, fn addressFunc) error {
		if path == "/sys/fs/bpf/map_traffic_local" {
			return local.read(fn)
		}
		return remote.read(fn)
	}
	// All IPv4 servers are in one AS and all IPv6 servers in another
	collector.lookupAs = func(addr bpf.BpfIn6Addr) asKey {
		if netip.AddrFrom16(addr.In6U.U6Addr8).Is4In6() {
			return asKey{asn: "64500", org: "Four"}
		}
		return asKey{asn: "64501", org: "Six"}
	}
	return collector
}

// gather returns the metrics as text, without the one that depends on the
// processes of the machine that runs the test.
func gather(t *testing.T, collector prometheus.Collector) string {
	t.Helper()

	registry := prometheus.NewRegistry()
	registry.MustRegister(collector)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	var text strings.Builder
	for _, family := range families {
		if family.GetName() == "tc_cpumap_up" {
			continue
		}
		if _, err := expfmt.MetricFamilyToText(&text, family); err != nil {
			t.Fatal(err)
		}
	}
	return text.String()
}

func TestOutput(t *testing.T) {
	want, err := os.ReadFile("testdata/metrics.txt")
	if err != nil {
		t.Fatal(err)
	}

	local := &testMap{entries: []testEntry{
		// Upload on one CPU, download on another, and a CPU that never saw it
		entry("10.1.1.5",
			bpf.BpfHostCounter{RxBytes: 5, RxPackets: 1, TxBytes: 300, TxPackets: 3, TcHandle: 0x11065, Mac: testMacA, LastSeen: 20},
			bpf.BpfHostCounter{RxBytes: 7000, RxPackets: 7, TcHandle: 0x11065, LastSeen: 10},
			bpf.BpfHostCounter{},
		),
		entry("2001:db8::5",
			bpf.BpfHostCounter{RxBytes: 60, RxPackets: 2, TxBytes: 40, TxPackets: 4, Mac: testMacB, LastSeen: 30},
			bpf.BpfHostCounter{RxBytes: 1, RxPackets: 1, TcHandle: 0x11065, Mac: testMacB, LastSeen: 40},
			bpf.BpfHostCounter{},
		),
	}}
	remote := &testMap{entries: []testEntry{
		entry("198.51.100.1",
			bpf.BpfHostCounter{TxBytes: 10, TxPackets: 1},
			bpf.BpfHostCounter{TxBytes: 5, TxPackets: 1, RxBytes: 3, RxPackets: 1},
		),
		entry("198.51.100.2", bpf.BpfHostCounter{TxBytes: 1, TxPackets: 1}),
		entry("2001:db8:f::1", bpf.BpfHostCounter{TxBytes: 7, TxPackets: 2}),
	}}

	got := gather(t, testCollector(slog.New(slog.DiscardHandler), local, remote))
	if got != string(want) {
		t.Errorf("got:\n%s\nwant:\n%s", got, want)
	}
}

// All rows of an address show the TC handle of its last packet, whatever CPU
// counted it and whatever hardware address that CPU's counter has. The rule is
// the same with --device-traffic.
func TestRowsShowNewestTcHandle(t *testing.T) {
	const (
		noClass  = uint32(0)
		oldClass = uint32(0x11065)
		newClass = uint32(0x21065)
	)
	counter := func(lastSeen uint64, tcHandle uint32, mac uint64) bpf.BpfHostCounter {
		return bpf.BpfHostCounter{TcHandle: tcHandle, Mac: mac, LastSeen: lastSeen}
	}

	for name, test := range map[string]struct {
		vals []bpf.BpfHostCounter
		want string
	}{
		"class changed": {
			[]bpf.BpfHostCounter{counter(10, oldClass, testMacA), counter(20, newClass, testMacA)}, "0x2:0x1065",
		},
		"class changed, newest first": {
			[]bpf.BpfHostCounter{counter(20, newClass, testMacA), counter(10, oldClass, testMacA)}, "0x2:0x1065",
		},
		"class changed, newest without a hardware address": {
			[]bpf.BpfHostCounter{counter(10, oldClass, testMacA), counter(20, newClass, 0)}, "0x2:0x1065",
		},
		"prefix added": {
			[]bpf.BpfHostCounter{counter(10, noClass, testMacA), counter(20, newClass, testMacA)}, "0x2:0x1065",
		},
		"prefix removed": {
			[]bpf.BpfHostCounter{counter(10, oldClass, testMacA), counter(20, noClass, testMacA)}, "0x0:0x0",
		},
		"prefix removed, old class without a hardware address": {
			[]bpf.BpfHostCounter{counter(10, oldClass, 0), counter(20, noClass, testMacA)}, "0x0:0x0",
		},
		"prefix removed, old class with a former hardware address": {
			[]bpf.BpfHostCounter{counter(10, oldClass, testMacB), counter(20, noClass, testMacA)}, "0x0:0x0",
		},
		"CPU that never saw the address": {
			[]bpf.BpfHostCounter{counter(10, oldClass, testMacA), {}}, "0x1:0x1065",
		},
	} {
		for _, growth := range []*growthCounters{nil, newGrowthCounters(nil)} {
			t.Run(fmt.Sprintf("%s, device traffic %t", name, growth != nil), func(t *testing.T) {
				local := &testMap{entries: []testEntry{
					entry("10.1.1.5", counter(1, oldClass, testMacA), counter(2, oldClass, testMacA)),
				}}
				collector := testCollector(slog.New(slog.DiscardHandler), local, &testMap{})
				collector.growth = growth
				gather(t, collector)

				local.entries[0].vals = test.vals
				got := gather(t, collector)
				rows := strings.Count(got, `",tc_handle="`)
				if rows == 0 || strings.Count(got, `",tc_handle="`+test.want+`"`) != rows {
					t.Errorf("got:\n%s\nwant TC handle %s in all rows of the address", got, test.want)
				}
			})
		}
	}
}

func TestIPTrafficFamily(t *testing.T) {
	local := &testMap{entries: []testEntry{
		entry("10.1.1.5", bpf.BpfHostCounter{RxBytes: 100, LastSeen: 1}),
		entry("2001:db8::5", bpf.BpfHostCounter{RxBytes: 100, LastSeen: 1}),
	}}
	for family, want := range map[string]string{
		familyAll: "10.1.1.5 2001:db8::5", familyIPv4: "10.1.1.5", familyIPv6: "2001:db8::5",
	} {
		for _, growth := range []*growthCounters{nil, newGrowthCounters(nil)} {
			collector := testCollector(slog.New(slog.DiscardHandler), local, &testMap{})
			collector.ipTrafficFamily = family
			collector.growth = growth

			var got []string
			for line := range strings.Lines(gather(t, collector)) {
				if row, found := strings.CutPrefix(line, `tc_cpumap_ip_traffic_local_rx_bytes_total{ip="`); found {
					got = append(got, row[:strings.Index(row, `"`)])
				}
			}
			if strings.Join(got, " ") != want {
				t.Errorf("%s, device traffic %t: got rows of %v, want %s", family, growth != nil, got, want)
			}
		}
	}
}

func TestFailedReadPrintsNoTotals(t *testing.T) {
	for message, err := range map[string]error{
		"Error reading map": errors.New("test"),
		"Error loading map": loadError{errors.New("test")},
	} {
		entries := []testEntry{entry("10.1.1.5", bpf.BpfHostCounter{RxBytes: 5})}
		var log strings.Builder
		collector := testCollector(
			slog.New(slog.NewTextHandler(&log, nil)),
			&testMap{entries, err}, &testMap{entries, err},
		)

		got := gather(t, collector)
		if !strings.Contains(got, "\ntc_cpumap_ip_traffic_local_rx_bytes_total{") {
			t.Errorf("got no row of the address that was read:\n%s", got)
		}
		if strings.Contains(got, "tc_handle_traffic") || strings.Contains(got, "as_traffic") {
			t.Errorf("got totals of a part of the map:\n%s", got)
		}
		for _, bpfMap := range []string{"map_traffic_local", "map_traffic_remote"} {
			want := `msg="` + message + `" map=/sys/fs/bpf/` + bpfMap + " error=test\n"
			if !strings.Contains(log.String(), want) {
				t.Errorf("got log:\n%s\nwant %s", log.String(), want)
			}
		}
	}
}

// By default there is no ASN database. Then nothing is printed from the remote
// map, so it is not read.
func TestNoASNDatabase(t *testing.T) {
	local := &testMap{entries: []testEntry{entry("10.1.1.5", bpf.BpfHostCounter{RxBytes: 5})}}
	collector := newTcCpumapCollector(slog.New(slog.DiscardHandler), nil, nil, familyAll, nil)
	var read []string
	collector.readMap = func(path string, fn addressFunc) error {
		read = append(read, path)
		return local.read(fn)
	}

	got := gather(t, collector)
	if !strings.Contains(got, "tc_handle_traffic") || strings.Contains(got, "as_traffic") {
		t.Errorf("want local traffic and no traffic by AS, got:\n%s", got)
	}
	if want := []string{"/sys/fs/bpf/map_traffic_local"}; !slices.Equal(read, want) {
		t.Errorf("read %v, want %v", read, want)
	}
}
