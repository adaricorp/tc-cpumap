package main

import (
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	_ "net/http/pprof"
	"os"
	"strconv"
	"strings"

	"github.com/IncSW/geoip2"
	"github.com/adaricorp/tc-cpumap/tc"
	"github.com/peterbourgon/ff/v4"
	"github.com/peterbourgon/ff/v4/ffhelp"
	"github.com/prometheus/client_golang/prometheus"
	versioncollector "github.com/prometheus/client_golang/prometheus/collectors/version"
	"github.com/prometheus/client_golang/prometheus/promhttp"
	"github.com/prometheus/common/promslog"
	"github.com/prometheus/common/version"
	"github.com/prometheus/exporter-toolkit/web"
)

var (
	asnDBPath       *string
	deviceTraffic   *bool
	ipTrafficFamily *string
	listenAddr      *[]string
	metricsPath     *string
	vlanClassOffset *uint64 // nil if not given
	webConfigFile   *string
	logger          *slog.Logger
)

// Print program usage
func printUsage(fs ff.Flags) {
	fmt.Fprintf(os.Stderr, "%s\n", ffhelp.Flags(fs))
	os.Exit(1)
}

// Print program version
func printVersion() {
	fmt.Printf("tc_cpumap_exporter v%s built on %s\n", version.Version, version.BuildDate)
	os.Exit(0)
}

// parseVlanClassOffset returns the value of --vlan-class-offset, or nil if it was
// not given.
func parseVlanClassOffset(text string, deviceTraffic bool) (*uint64, error) {
	if text == "" {
		return nil, nil
	}
	if !deviceTraffic {
		return nil, errors.New("--vlan-class-offset is only used with --device-traffic")
	}
	offset, err := strconv.ParseUint(text, 0, 64)
	if err != nil {
		return nil, fmt.Errorf("--vlan-class-offset: %w", err)
	}
	if offset >= uint64(tc.TC_H_MIN_MASK) {
		return nil, fmt.Errorf(
			"--vlan-class-offset must be below %d, the highest minor ID of a TC class",
			tc.TC_H_MIN_MASK,
		)
	}
	return &offset, nil
}

// Parse command line flags. In init() this would also read the command line of
// the unit tests.
func parseFlags() {
	defaultLogLevel := "info"
	logLevels := []string{defaultLogLevel}
	for _, l := range promslog.LevelFlagOptions {
		if l == defaultLogLevel {
			continue
		}
		logLevels = append(logLevels, l)
	}

	fs := ff.NewFlagSet("tc_cpumap_exporter")
	displayVersion := fs.BoolLong("version", "Print version")
	listenAddr = fs.StringSetLong(
		"web.listen-address",
		"Addresses on which to expose metrics and web interface. Repeatable for multiple addresses. (default: :9812)",
	)
	metricsPath = fs.StringLong(
		"web.telemetry-path",
		"/metrics",
		"Path under which to expose metrics.",
	)
	webConfigFile = fs.StringLong(
		"web.config.file",
		"",
		"Path to configuration file that can enable TLS or authentication. See: https://github.com/prometheus/exporter-toolkit/blob/master/docs/web-configuration.md",
	)
	logLevel := fs.StringEnumLong(
		"log.level",
		fmt.Sprintf(
			"Only log messages with the given severity or above. (valid options: %s)",
			strings.Join(logLevels, ", "),
		),
		logLevels...,
	)
	logFormat := fs.StringEnumLong(
		"log.format",
		fmt.Sprintf(
			"Output format of log messages. (valid options: %s)",
			strings.Join(promslog.FormatFlagOptions, ", "),
		),
		promslog.FormatFlagOptions...,
	)
	asnDBPath = fs.StringLong(
		"maxmind.asn-db.path",
		"",
		"Path to GeoLite2-ASN.mmdb file (optional)",
	)
	deviceTraffic = fs.BoolLong(
		"device-traffic",
		"Print total traffic per device (MAC address), over all its addresses. The other traffic counters then also count from the first scrape, with one row per address and device, and do not step back when an address leaves the eBPF map. A row that the scrape before did not have, which after a restart is every row, keeps its starting value for 45 seconds and then catches up. So use rate() over several minutes, and scrape more often than every 45 seconds if more than one server reads the exporter.",
	)
	vlanClassOffsetText := fs.StringLong(
		"vlan-class-offset",
		"",
		fmt.Sprintf(
			"Number to subtract from the minor ID of a TC class to get the VLAN ID that --device-traffic prints. Can be 0. Without it, the VLAN ID is printed as 0, not known, and each device metric has at most %d rows instead of %d.",
			maxDeviceRows/2, maxDeviceRows,
		),
	)
	families := []string{familyAll, familyIPv4, familyIPv6} // the first is the default
	ipTrafficFamily = fs.StringEnumLong(
		"ip-traffic-family",
		fmt.Sprintf(
			"Address family to print per address traffic for. (valid options: %s)",
			strings.Join(families, ", "),
		),
		families...,
	)

	err := ff.Parse(fs, os.Args[1:])
	if err == nil {
		vlanClassOffset, err = parseVlanClassOffset(*vlanClassOffsetText, *deviceTraffic)
	}

	if err != nil {
		if !errors.Is(err, ff.ErrHelp) {
			fmt.Fprintf(os.Stderr, "%v\n\n", err)
		}
		printUsage(fs)
	}

	if *displayVersion {
		printVersion()
	}

	logConfig := &promslog.Config{
		Level:  promslog.NewLevel(),
		Format: promslog.NewFormat(),
	}
	if err := logConfig.Level.Set(*logLevel); err != nil {
		fmt.Fprintf(os.Stderr, "Error setting log level: %v\n", err)
	}
	if err := logConfig.Format.Set(*logFormat); err != nil {
		fmt.Fprintf(os.Stderr, "Error setting log format: %v\n", err)
	}
	logger = promslog.New(logConfig)

	if len(*listenAddr) == 0 {
		// Set default value
		listenAddr = &[]string{":9812"}
	}
}

func main() {
	parseFlags()

	webConfig := web.FlagConfig{
		WebListenAddresses: listenAddr,
		WebConfigFile:      webConfigFile,
	}

	logger.Info(
		"Starting tc_cpumap_exporter",
		"version", version.Info(),
		"build_context", version.BuildContext(),
	)

	var tcHandleNames tc.TcHandleNames
	if _, err := os.Stat(tc.TC_CLASS_FILE); err == nil {
		tcHandleNames, err = tc.ParseTcClassFile(tc.TC_CLASS_FILE)
		if err != nil {
			logger.Error("Error parsing TC class names", "error", err.Error())
		}
	}

	var asnReader *geoip2.ASNReader
	if *asnDBPath != "" {
		var err error
		asnReader, err = geoip2.NewASNReaderFromFile(*asnDBPath)
		if err != nil {
			logger.Error("Error opening ASN database", "error", err.Error())
		}
	}

	versionCollector := versioncollector.NewCollector("tc_cpumap")
	prometheus.MustRegister(versionCollector)

	var growth *growthCounters
	if *deviceTraffic {
		growth = newGrowthCounters(vlanClassOffset)
	}

	tcCpumapCollector := newTcCpumapCollector(
		logger,
		tcHandleNames,
		asnReader,
		*ipTrafficFamily,
		growth,
	)
	prometheus.MustRegister(tcCpumapCollector)

	http.Handle(*metricsPath, promhttp.Handler())
	http.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if _, err := w.Write(
			[]byte(`<html>
<head><title>tc-cpumap exporter</title></head>
<body>
<h1>tc-cpumap exporter</h1>
<p><a href='` + *metricsPath + `'>Metrics</a></p>
<h2>Build</h2>
<pre>` + version.Info() + ` ` + version.BuildContext() + `</pre>
</body>
</html>`)); err != nil {
			logger.Error("Error writing HTTP response", "error", err.Error())
		}
	})

	srv := &http.Server{}
	if err := web.ListenAndServe(srv, &webConfig, logger); err != nil {
		logger.Error("Error starting HTTP server", "error", err.Error())
		os.Exit(1)
	}
}
