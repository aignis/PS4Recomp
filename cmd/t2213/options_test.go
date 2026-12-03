package main

import "testing"

func TestMemoryOrderOptions(t *testing.T) {
	for _, c := range []struct {
		args                   []string
		tso, meta, unsupported bool
	}{
		{[]string{"image", "source", "out"}, true, false, false},
		{[]string{"-tso=false", "--record-unsupported", "--metadata-only", "image", "source", "out"}, false, true, true},
		{[]string{"--metadata-only", "--record-unsupported", "-tso=true", "image", "source", "out"}, true, true, true},
	} {
		o, args, err := parseOptions(c.args)
		if err != nil || len(args) != 3 || o.tso != c.tso || o.metadataOnly != c.meta || o.recordUnsupported != c.unsupported {
			t.Fatalf("%v: %+v %v %v", c.args, o, args, err)
		}
	}
	for _, args := range [][]string{{"-tso=invalid"}, {"--unknown"}} {
		if _, _, err := parseOptions(args); err == nil {
			t.Fatalf("accepted %v", args)
		}
	}
}
