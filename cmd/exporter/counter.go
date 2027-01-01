package main

import "time"

// How long a row keeps its starting value. Then it catches up in one step, so the
// rate over a short time is first 0 and then too high.
//
// Prometheus takes the first value of a row that was not there before as a
// starting point, so traffic that is already in that value does not count. One
// scrape with the starting value is not enough: it can time out, or be somebody
// else's. The time runs from the first scrape by any reader, so only a server that
// scrapes more often than this is sure to get the starting value too.
const startPrinted = 45 * time.Second

// scrape is one scrape of the exporter. It reads each traffic map once.
type scrape struct {
	number uint64 // from 1
	time   time.Time
}

// counter is the total of one row, added up from growth.
type counter struct {
	total   traffic
	printed traffic // the last value printed

	lastScrape uint64    // number of the last scrape that printed it
	started    time.Time // when it was printed after a scrape without it
}

// wasPrinted reports whether the scrape before this one printed the row.
func (c *counter) wasPrinted(now scrape) bool {
	return c.lastScrape != 0 && c.lastScrape == now.number-1
}

// finished reports whether the row has shown all that it counted. Until then it
// has to stay.
func (c *counter) finished() bool {
	return c.printed == c.total
}

// print returns the value for a scrape. A row starts at the last value that was
// printed, which is 0 for a new one.
func (c *counter) print(now scrape) traffic {
	if !c.wasPrinted(now) {
		c.started = now.time
	}
	c.lastScrape = now.number
	if now.time.Sub(c.started) >= startPrinted {
		c.printed = c.total
	}
	return c.printed
}

// totals keeps one counter for each TC handle or AS for as long as the exporter
// runs.
type totals[K comparable] map[K]*totalRow

type totalRow struct {
	counter
	lastSeen uint64 // number of the last scrape that found it in the map
}

func (t totals[K]) add(key K, growth traffic, now scrape) {
	row, exists := t[key]
	if !exists {
		row = &totalRow{}
		t[key] = row
	}
	row.lastSeen = now.number
	row.total = row.total.plus(growth)
}

// print calls fn for each key that still has an address in the map.
func (t totals[K]) print(from *trackedMap, now scrape, fn func(key K, value traffic)) {
	for key, row := range t {
		if from.holds(row.lastSeen) || !row.finished() {
			fn(key, row.print(now))
		}
	}
}
