package main

import (
	"errors"
	"log/slog"
	"net"
	"net/netip"
	"path"
	"sort"
	"strconv"

	"github.com/IncSW/geoip2"
	"github.com/adaricorp/tc-cpumap/bpf"
	"github.com/adaricorp/tc-cpumap/mac"
	"github.com/adaricorp/tc-cpumap/tc"
	"github.com/mitchellh/go-ps"
	"github.com/prometheus/client_golang/prometheus"
)

const (
	namespace = "tc_cpumap"

	localMap  = "map_traffic_local"
	remoteMap = "map_traffic_remote"
)

type hostKey struct {
	ip  bpf.BpfIn6Addr
	mac uint64
}

type asKey struct {
	asn string
	org string
}

// traffic is what one row of the traffic metrics counts.
type traffic struct {
	rxBytes   uint64
	rxPackets uint64
	txBytes   uint64
	txPackets uint64
}

func countedBy(val bpf.BpfHostCounter) traffic {
	return traffic{
		rxBytes:   val.RxBytes,
		rxPackets: val.RxPackets,
		txBytes:   val.TxBytes,
		txPackets: val.TxPackets,
	}
}

func (t traffic) plus(other traffic) traffic {
	return traffic{
		rxBytes:   t.rxBytes + other.rxBytes,
		rxPackets: t.rxPackets + other.rxPackets,
		txBytes:   t.txBytes + other.txBytes,
		txPackets: t.txPackets + other.txPackets,
	}
}

type tcCpumapCollector struct {
	logger        *slog.Logger
	tcHandleNames tc.TcHandleNames
	// Returns the AS of an address, nil without an ASN database
	lookupAs func(addr bpf.BpfIn6Addr) asKey
	readMap  func(path string, fn addressFunc) error

	up *prometheus.Desc

	ipTrafficLocalRxBytes         *prometheus.Desc
	ipTrafficLocalRxPackets       *prometheus.Desc
	ipTrafficLocalTxBytes         *prometheus.Desc
	ipTrafficLocalTxPackets       *prometheus.Desc
	tcHandleTrafficLocalRxBytes   *prometheus.Desc
	tcHandleTrafficLocalRxPackets *prometheus.Desc
	tcHandleTrafficLocalTxBytes   *prometheus.Desc
	tcHandleTrafficLocalTxPackets *prometheus.Desc
	asTrafficRemoteRxBytes        *prometheus.Desc
	asTrafficRemoteRxPackets      *prometheus.Desc
	asTrafficRemoteTxBytes        *prometheus.Desc
	asTrafficRemoteTxPackets      *prometheus.Desc
}

func newTcCpumapCollector(
	logger *slog.Logger,
	tcHandleNames tc.TcHandleNames,
	asnReader *geoip2.ASNReader,
) *tcCpumapCollector {
	ipTrafficLocalLabels := []string{"ip", "mac", "tc_handle", "tc_handle_name"}
	ipTrafficRemoteLabels := []string{"as_num", "as_org"}
	tcHandleTrafficLabels := []string{"tc_handle", "tc_handle_name"}

	up := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "", "up"),
		"Is the program running.",
		nil,
		nil,
	)

	ipTrafficLocalRxBytes := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "ip_traffic_local", "rx_bytes_total"),
		"Bytes received from local network hosts.",
		ipTrafficLocalLabels,
		nil,
	)
	ipTrafficLocalRxPackets := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "ip_traffic_local", "rx_packets_total"),
		"Packets received from local network hosts.",
		ipTrafficLocalLabels,
		nil,
	)
	ipTrafficLocalTxBytes := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "ip_traffic_local", "tx_bytes_total"),
		"Bytes sent to local network hosts.",
		ipTrafficLocalLabels,
		nil,
	)
	ipTrafficLocalTxPackets := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "ip_traffic_local", "tx_packets_total"),
		"Packets sent from local network hosts.",
		ipTrafficLocalLabels,
		nil,
	)

	tcHandleTrafficLocalRxBytes := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tc_handle_traffic_local", "rx_bytes_total"),
		"Bytes received from local network hosts.",
		tcHandleTrafficLabels,
		nil,
	)
	tcHandleTrafficLocalRxPackets := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tc_handle_traffic_local", "rx_packets_total"),
		"Packets received from local network hosts.",
		tcHandleTrafficLabels,
		nil,
	)
	tcHandleTrafficLocalTxBytes := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tc_handle_traffic_local", "tx_bytes_total"),
		"Bytes sent to local network hosts.",
		tcHandleTrafficLabels,
		nil,
	)
	tcHandleTrafficLocalTxPackets := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "tc_handle_traffic_local", "tx_packets_total"),
		"Packets sent from local network hosts.",
		tcHandleTrafficLabels,
		nil,
	)

	asTrafficRemoteRxBytes := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "as_traffic_remote", "rx_bytes_total"),
		"Bytes received from remote autonomous systems.",
		ipTrafficRemoteLabels,
		nil,
	)
	asTrafficRemoteRxPackets := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "as_traffic_remote", "rx_packets_total"),
		"Packets received from remote autonomous systems.",
		ipTrafficRemoteLabels,
		nil,
	)
	asTrafficRemoteTxBytes := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "as_traffic_remote", "tx_bytes_total"),
		"Bytes sent to remote autonomous systems.",
		ipTrafficRemoteLabels,
		nil,
	)
	asTrafficRemoteTxPackets := prometheus.NewDesc(
		prometheus.BuildFQName(namespace, "as_traffic_remote", "tx_packets_total"),
		"Packets sent from remote autonomous systems.",
		ipTrafficRemoteLabels,
		nil,
	)

	var lookupAs func(bpf.BpfIn6Addr) asKey
	if asnReader != nil {
		lookupAs = func(addr bpf.BpfIn6Addr) asKey {
			return asFromDatabase(asnReader, addr)
		}
	}

	return &tcCpumapCollector{
		logger:                        logger,
		tcHandleNames:                 tcHandleNames,
		lookupAs:                      lookupAs,
		readMap:                       readMap,
		up:                            up,
		ipTrafficLocalRxBytes:         ipTrafficLocalRxBytes,
		ipTrafficLocalRxPackets:       ipTrafficLocalRxPackets,
		ipTrafficLocalTxBytes:         ipTrafficLocalTxBytes,
		ipTrafficLocalTxPackets:       ipTrafficLocalTxPackets,
		tcHandleTrafficLocalRxBytes:   tcHandleTrafficLocalRxBytes,
		tcHandleTrafficLocalRxPackets: tcHandleTrafficLocalRxPackets,
		tcHandleTrafficLocalTxBytes:   tcHandleTrafficLocalTxBytes,
		tcHandleTrafficLocalTxPackets: tcHandleTrafficLocalTxPackets,
		asTrafficRemoteRxBytes:        asTrafficRemoteRxBytes,
		asTrafficRemoteRxPackets:      asTrafficRemoteRxPackets,
		asTrafficRemoteTxBytes:        asTrafficRemoteTxBytes,
		asTrafficRemoteTxPackets:      asTrafficRemoteTxPackets,
	}
}

func (collector *tcCpumapCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- collector.up

	ch <- collector.ipTrafficLocalRxBytes
	ch <- collector.ipTrafficLocalRxPackets
	ch <- collector.ipTrafficLocalTxBytes
	ch <- collector.ipTrafficLocalTxPackets
	ch <- collector.tcHandleTrafficLocalRxBytes
	ch <- collector.tcHandleTrafficLocalRxPackets
	ch <- collector.tcHandleTrafficLocalTxBytes
	ch <- collector.tcHandleTrafficLocalTxPackets
	ch <- collector.asTrafficRemoteRxBytes
	ch <- collector.asTrafficRemoteRxPackets
	ch <- collector.asTrafficRemoteTxBytes
	ch <- collector.asTrafficRemoteTxPackets
}

func (collector *tcCpumapCollector) Collect(ch chan<- prometheus.Metric) {
	collector.collectLocalTraffic(ch)
	// Remote traffic is only reported by AS
	if collector.lookupAs != nil {
		collector.collectRemoteTraffic(ch)
	}
	collector.collectProcessHealth(ch)
}

// readTraffic calls fn for each address in a traffic map, and logs the error if
// that fails.
func (collector *tcCpumapCollector) readTraffic(bpfMap string, fn addressFunc) error {
	mapPath := path.Join(bpf.MapPinPath, bpfMap)

	err := collector.readMap(mapPath, fn)
	if err != nil {
		message := "Error reading map"
		if errors.As(err, &loadError{}) {
			message = "Error loading map"
		}
		collector.logger.Error(message, "map", mapPath, "error", err.Error())
	}
	return err
}

func (collector *tcCpumapCollector) collectLocalTraffic(ch chan<- prometheus.Metric) {
	tcHandleAggData := map[uint32]traffic{}

	err := collector.readTraffic(localMap, func(key bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) {
		// Sort by last seen, because a row shows the TC handle of its first counter
		sort.Slice(vals, func(a, b int) bool {
			return vals[a].LastSeen < vals[b].LastSeen
		})

		hostAggData := map[hostKey]traffic{}
		tcHandles := map[hostKey]uint32{}

		for _, val := range vals {
			host := hostKey{
				ip:  key,
				mac: val.Mac,
			}
			if _, exists := tcHandles[host]; !exists {
				tcHandles[host] = val.TcHandle
			}

			hostAggData[host] = hostAggData[host].plus(countedBy(val))
			tcHandleAggData[val.TcHandle] = tcHandleAggData[val.TcHandle].plus(countedBy(val))
		}

		for host, stats := range hostAggData {
			collector.sendIPTraffic(ch, host, tcHandles[host], stats)
		}
	})
	if err != nil {
		// The sum over part of a map would look like a counter reset
		return
	}

	for handle, stats := range tcHandleAggData {
		collector.sendTcHandleTraffic(ch, handle, stats)
	}
}

func (collector *tcCpumapCollector) collectRemoteTraffic(ch chan<- prometheus.Metric) {
	asAggData := map[asKey]traffic{}

	err := collector.readTraffic(remoteMap, func(key bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) {
		as := collector.lookupAs(key)
		for _, val := range vals {
			asAggData[as] = asAggData[as].plus(countedBy(val))
		}
	})
	if err != nil {
		// The sum over part of a map would look like a counter reset
		return
	}

	for as, stats := range asAggData {
		collector.sendAsTraffic(ch, as, stats)
	}
}

func asFromDatabase(asnReader *geoip2.ASNReader, addr bpf.BpfIn6Addr) asKey {
	ip := netip.AddrFrom16(addr.In6U.U6Addr8)
	record, err := asnReader.Lookup(net.IP(ip.Unmap().AsSlice()))
	if err != nil {
		return asKey{
			asn: "unknown",
			org: "unknown",
		}
	}

	return asKey{
		asn: strconv.Itoa(int(record.AutonomousSystemNumber)),
		org: record.AutonomousSystemOrganization,
	}
}

func (collector *tcCpumapCollector) sendIPTraffic(
	ch chan<- prometheus.Metric,
	host hostKey,
	handle uint32,
	stats traffic,
) {
	tcHandleString := tc.TcHandleString(handle)
	labels := []string{
		netip.AddrFrom16(host.ip.In6U.U6Addr8).Unmap().String(),
		mac.MacAddress(host.mac).String(),
		tcHandleString,
		collector.tcHandleNames[tcHandleString],
	}

	sendCounter(ch, collector.ipTrafficLocalRxBytes, stats.rxBytes, labels...)
	sendCounter(ch, collector.ipTrafficLocalRxPackets, stats.rxPackets, labels...)
	sendCounter(ch, collector.ipTrafficLocalTxBytes, stats.txBytes, labels...)
	sendCounter(ch, collector.ipTrafficLocalTxPackets, stats.txPackets, labels...)
}

func (collector *tcCpumapCollector) sendTcHandleTraffic(
	ch chan<- prometheus.Metric,
	handle uint32,
	stats traffic,
) {
	tcHandleString := tc.TcHandleString(handle)
	labels := []string{tcHandleString, collector.tcHandleNames[tcHandleString]}

	sendCounter(ch, collector.tcHandleTrafficLocalRxBytes, stats.rxBytes, labels...)
	sendCounter(ch, collector.tcHandleTrafficLocalRxPackets, stats.rxPackets, labels...)
	sendCounter(ch, collector.tcHandleTrafficLocalTxBytes, stats.txBytes, labels...)
	sendCounter(ch, collector.tcHandleTrafficLocalTxPackets, stats.txPackets, labels...)
}

func (collector *tcCpumapCollector) sendAsTraffic(
	ch chan<- prometheus.Metric,
	as asKey,
	stats traffic,
) {
	labels := []string{as.asn, as.org}

	sendCounter(ch, collector.asTrafficRemoteRxBytes, stats.rxBytes, labels...)
	sendCounter(ch, collector.asTrafficRemoteRxPackets, stats.rxPackets, labels...)
	sendCounter(ch, collector.asTrafficRemoteTxBytes, stats.txBytes, labels...)
	sendCounter(ch, collector.asTrafficRemoteTxPackets, stats.txPackets, labels...)
}

func sendCounter(
	ch chan<- prometheus.Metric,
	desc *prometheus.Desc,
	count uint64,
	labels ...string,
) {
	ch <- prometheus.MustNewConstMetric(
		desc,
		prometheus.CounterValue,
		float64(count),
		labels...,
	)
}

func (collector *tcCpumapCollector) collectProcessHealth(ch chan<- prometheus.Metric) {
	tcCpumapPid := 0

	pids, err := ps.Processes()
	if err != nil {
		collector.logger.Error(
			"Error getting process list",
			"error", err.Error(),
		)
	} else {
		for _, p := range pids {
			if p.Executable() == "tc_cpumap" {
				tcCpumapPid = p.Pid()
				break
			}
		}
	}

	if tcCpumapPid >= 1 {
		ch <- prometheus.MustNewConstMetric(
			collector.up,
			prometheus.GaugeValue,
			float64(1),
		)
	} else {
		ch <- prometheus.MustNewConstMetric(
			collector.up,
			prometheus.GaugeValue,
			float64(0),
		)
	}
}
