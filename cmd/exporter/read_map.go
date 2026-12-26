package main

import (
	"errors"

	"github.com/adaricorp/tc-cpumap/bpf"
	"github.com/cilium/ebpf"
)

// Addresses to ask for in one batch read, which fails if a hash bucket holds
// more. A traffic map has more buckets than addresses, so a bucket holds a few.
const batchSize = 1024

// addressFunc is called for an address in a traffic map, with one counter for
// each possible CPU. vals is only valid during the call.
type addressFunc func(key bpf.BpfIn6Addr, vals []bpf.BpfHostCounter)

// loadError is returned for a map that could not be opened.
type loadError struct{ error }

// readMap calls fn once for each address in a pinned traffic map. After an
// error, it can have been called for part of them.
func readMap(path string, fn addressFunc) error {
	cpus, err := ebpf.PossibleCPU()
	if err != nil {
		return loadError{err}
	}

	m, err := ebpf.LoadPinnedMap(
		path,
		&ebpf.LoadPinOptions{
			ReadOnly: true,
		},
	)
	if err != nil {
		return loadError{err}
	}
	defer m.Close() //nolint:errcheck

	var cursor ebpf.MapBatchCursor
	return readBatches(
		cpus,
		func(keys []bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) (int, error) {
			return m.BatchLookup(&cursor, keys, vals, nil)
		},
		fn,
	)
}

// readBatches calls fn for each address that next returns. The kernel returns
// whole hash buckets, so no address comes twice. Reading one address at a time
// starts again from the first one if the last one read has left the map.
func readBatches(
	cpus int,
	next func(keys []bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) (int, error),
	fn addressFunc,
) error {
	keys := make([]bpf.BpfIn6Addr, batchSize)
	vals := make([]bpf.BpfHostCounter, batchSize*cpus)

	for {
		n, err := next(keys, vals)
		// The end of the map comes together with the last addresses
		end := errors.Is(err, ebpf.ErrKeyNotExist)
		if err != nil && !end {
			return err
		}

		for i := range n {
			fn(keys[i], vals[i*cpus:(i+1)*cpus])
		}
		if end {
			return nil
		}
	}
}
