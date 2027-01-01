package main

import "testing"

func TestParseVlanClassOffset(t *testing.T) {
	if offset, err := parseVlanClassOffset("", false); offset != nil || err != nil {
		t.Errorf("not given: got %v and error %v, want neither", offset, err)
	}
	for text, want := range map[string]uint64{"0": 0, "4096": 4096, "0x1000": 4096, "65534": 65534} {
		if offset, err := parseVlanClassOffset(text, true); err != nil || *offset != want {
			t.Errorf("%s: got error %v, want offset %d", text, err, want)
		}
	}
	for _, text := range []string{"65535", "-1", "vlan"} {
		if _, err := parseVlanClassOffset(text, true); err == nil {
			t.Errorf("%s was not refused", text)
		}
	}
	if _, err := parseVlanClassOffset("4096", false); err == nil {
		t.Error("an offset without --device-traffic was not refused")
	}
}
