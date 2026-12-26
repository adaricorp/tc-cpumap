package main

import (
	"errors"
	"fmt"
	"reflect"
	"slices"
	"testing"

	"github.com/adaricorp/tc-cpumap/bpf"
	"github.com/cilium/ebpf"
)

func TestReadBatches(t *testing.T) {
	first := []testEntry{
		entry("10.0.0.1", bpf.BpfHostCounter{RxBytes: 1}, bpf.BpfHostCounter{RxBytes: 2}),
		entry("10.0.0.2", bpf.BpfHostCounter{RxBytes: 3}, bpf.BpfHostCounter{RxBytes: 4}),
	}
	last := []testEntry{
		entry("10.0.0.3", bpf.BpfHostCounter{RxBytes: 5}, bpf.BpfHostCounter{RxBytes: 6}),
	}
	end := fmt.Errorf("map batch lookup: %w", ebpf.ErrKeyNotExist)
	failure := errors.New("read failed")

	for name, test := range map[string]struct {
		batches [][]testEntry
		err     error // comes with the last batch
		want    []testEntry
		wantErr error
	}{
		"last batch is short": {[][]testEntry{first, last}, end, slices.Concat(first, last), nil},
		"empty map":           {[][]testEntry{nil}, end, nil, nil},
		"read that fails":     {[][]testEntry{first, nil}, failure, first, failure},
	} {
		t.Run(name, func(t *testing.T) {
			next := func(keys []bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) (int, error) {
				batch := test.batches[0]
				test.batches = test.batches[1:]
				for i, entry := range batch {
					keys[i] = entry.key
					copy(vals[i*2:], entry.vals)
				}
				if len(test.batches) == 0 {
					return len(batch), test.err
				}
				return len(batch), nil
			}

			var got []testEntry
			err := readBatches(2, next, func(key bpf.BpfIn6Addr, vals []bpf.BpfHostCounter) {
				got = append(got, testEntry{key, slices.Clone(vals)})
			})
			if err != test.wantErr {
				t.Errorf("got error %v, want %v", err, test.wantErr)
			}
			if !reflect.DeepEqual(got, test.want) {
				t.Errorf("got %v, want %v", got, test.want)
			}
		})
	}
}
