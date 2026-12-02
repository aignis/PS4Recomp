package main

import (
	"bytes"
	"encoding/json"
	"os"
	"regexp"
	"strings"
	"testing"
)

func TestCorpus(t *testing.T) {
	b, e := os.ReadFile(os.Getenv("T2236_CORPUS"))
	if e != nil {
		t.Fatal(e)
	}
	var cases []struct {
		Name string
		Addr uint64
		Ops  []string
	}
	if e = json.Unmarshal(b, &cases); e != nil {
		t.Fatal(e)
	}
	for _, c := range cases {
		if !validSavedShim(c.Ops, c.Addr) {
			t.Errorf("rejected %s: %v", c.Name, c.Ops)
		}
	}
	t.Logf("accepted %d corpus shims", len(cases))
}
func TestTemplates(t *testing.T) {
	base := []string{"adrp x0, _shim_unresolved_stub", "add  x0, x0, :lo12:_shim_unresolved_stub", "movz x1, #0x48b0", "movk x1, #0x1cf, lsl #16", "b    _recomp_call_shim"}
	if !validSavedShim(base, 0x1cf48b0) {
		t.Fatal("code_462:44816")
	}
	for _, v := range []struct{ a, b string }{{"adrp x0, _shim_unresolved_stub@PAGE", "add  x0, x0, _shim_unresolved_stub@PAGEOFF"}, {"adrp x0, :pg_hi21:_shim_unresolved_stub", "add  x0, x0, #:lo12:_shim_unresolved_stub"}} {
		ops := append([]string(nil), base...)
		ops[0] = v.a
		ops[1] = v.b
		if !validSavedShim(ops, 0x1cf48b0) {
			t.Fatal(v)
		}
	}
	for n := 0; n < 4; n++ {
		if validSavedShim(base[:n], 0x1cf48b0) {
			t.Fatal("short body")
		}
	}
	for _, v := range []struct {
		i int
		s string
	}{{0, "adrp x2, _shim_unresolved_stub"}, {1, "add  x0, x0, :lo12:_shim_other"}, {1, "add  x0, x2, :lo12:_shim_unresolved_stub"}, {1, "add  x0, x0, _shim_unresolved_stub@PAGEOFF"}, {2, "movz x2, #0x48b0"}, {2, "movz x1, #0x148b0"}, {2, "movz x1, #0x48b1"}, {3, "movk x1, #0x1cf, lsl #15"}, {3, "movk x1, #0x1cf, lsl #64"}, {4, "bl   _recomp_call_shim"}, {4, "b    _recomp_call_shim_extra"}, {0, "adrp x0, _shim_unresolved_stub+8"}} {
		ops := append([]string(nil), base...)
		ops[v.i] = v.s
		if validSavedShim(ops, 0x1cf48b0) {
			t.Errorf("accepted mutation %v", v)
		}
	}
	if validSavedShim(base, 0x1cf48b1) {
		t.Fatal("wrong addr")
	}
	for _, op := range []string{"adds x0, x0, #1", "bl pf_bridge", ".word 1, 0", "movk x1, #0x1cf, lsl #16"} {
		ops := append([]string(nil), base[:4]...)
		ops = append(ops, op, base[4])
		if validSavedShim(ops, 0x1cf48b0) {
			t.Fatal("extra op", op)
		}
	}
	high := []string{base[0], base[1], "movz x1, #0x1234", "movk x1, #0x5678, lsl #16", "movk x1, #0x9abc, lsl #32", "movk x1, #0xdef0, lsl #48", base[4]}
	if !validSavedShim(high, 0xdef09abc56781234) {
		t.Fatal("64-bit")
	}
	high[3], high[4] = high[4], high[3]
	if validSavedShim(high, 0xdef09abc56781234) {
		t.Fatal("unordered shifts")
	}
}

func sanitize(raw []byte) (res []byte, rejected bool) {
	defer func() {
		if recover() != nil {
			rejected = true
		}
	}()
	hook := regexp.MustCompile(`(?m)^    // PF BEGIN\n    stp x29, x30, \[sp, #-16\]!\n    bl pf_bridge\n    \.word [0-9]+, 0\n    \.quad [0-9]+\n    ldp x29, x30, \[sp\], #16\n    // PF END\n`)
	raw = hook.ReplaceAll(raw, nil)
	if bytes.Contains(raw, []byte("pf_bridge")) || bytes.Contains(raw, []byte("PF BEGIN")) {
		panic("uncertified profiler hook")
	}

	return raw, false
}

func TestProfilerResidual(t *testing.T) {
	good := "    // PF BEGIN\n    stp x29, x30, [sp, #-16]!\n    bl pf_bridge\n    .word 1, 0\n    .quad 30361776\n    ldp x29, x30, [sp], #16\n    // PF END\n"
	if b, rejected := sanitize([]byte(good)); rejected || len(b) != 0 {
		t.Fatal("certified hook")
	}
	for _, s := range []string{"bl pf_bridge\n", "// PF BEGIN\n", strings.Replace(good, ".word 1, 0", ".word 1, 1", 1)} {
		if _, rejected := sanitize([]byte(s)); !rejected {
			t.Fatal("residual accepted")
		}
	}
}

