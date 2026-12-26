package main

import (
	"errors"
	"sync"
	"time"

	"github.com/adaricorp/tc-cpumap/bpf"
	"github.com/prometheus/client_golang/prometheus"
)

// growthCounters is what the exporter remembers between scrapes with
// --device-traffic. Its counters can start again at 0, but do not step back part
// of the way.
type growthCounters struct {
	mutex sync.Mutex // held for a whole scrape
	clock func() time.Time
	now   scrape // the one that runs

	local  *trackedMap
	remote *trackedMap

	devices   *deviceTotals
	tcHandles totals[uint32]
	ases      totals[asKey]
}

func newGrowthCounters(vlanClassOffset *uint64) *growthCounters {
	return &growthCounters{
		clock:     time.Now,
		local:     newTrackedMap(),
		remote:    newTrackedMap(),
		devices:   newDeviceTotals(vlanClassOffset),
		tcHandles: totals[uint32]{},
		ases:      totals[asKey]{},
	}
}

func (collector *tcCpumapCollector) collectLocalGrowth(ch chan<- prometheus.Metric) {
	counters, now := collector.growth, collector.growth.now

	err := collector.readTraffic(localMap, func(key bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) {
		addr, growth := counters.local.observe(key, vals, now)
		addr.setOwner(growth)
		if collector.printsAddress(key) {
			addr.addToRows(growth, newestTcHandle(vals), now)
		}
		counters.devices.add(key, addr, growth, now)
		for _, slot := range growth {
			counters.tcHandles.add(slot.tcHandle, slot.traffic, now)
		}
	})
	counters.local.finish(err == nil, now)
	counters.devices.finish(now)
	if errors.As(err, &loadError{}) {
		return
	}

	// After a read that failed part-way, the totals are right for what was read
	for key, addr := range counters.local.addrs {
		for i := range addr.rows {
			row := &addr.rows[i]
			if counters.local.holds(addr.lastSeen.number) || !row.finished() {
				collector.sendIPTraffic(ch, hostKey{key, row.mac}, row.tcHandle, row.print(now))
			}
		}
	}
	counters.tcHandles.print(counters.local, now, func(handle uint32, value traffic) {
		collector.sendTcHandleTraffic(ch, handle, value)
	})
	hidden := counters.devices.print(now, func(device deviceKey, value traffic) {
		collector.sendDeviceTraffic(ch, device, value)
	})
	sendCounter(ch, collector.unknownDeviceTrafficLocalRxBytes, counters.devices.unknownRxBytes)
	ch <- prometheus.MustNewConstMetric(
		collector.deviceTrafficLocalHiddenRows,
		prometheus.GaugeValue,
		float64(hidden),
	)
}

func (collector *tcCpumapCollector) collectRemoteGrowth(ch chan<- prometheus.Metric) {
	counters, now := collector.growth, collector.growth.now

	err := collector.readTraffic(remoteMap, func(key bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) {
		as := collector.lookupAs(key)
		_, growth := counters.remote.observe(key, vals, now)
		for _, slot := range growth {
			counters.ases.add(as, slot.traffic, now)
		}
	})
	counters.remote.finish(err == nil, now)
	if errors.As(err, &loadError{}) {
		return
	}

	counters.ases.print(counters.remote, now, func(as asKey, value traffic) {
		collector.sendAsTraffic(ch, as, value)
	})
}
