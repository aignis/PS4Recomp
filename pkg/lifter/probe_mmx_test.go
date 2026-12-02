package lifter

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Probe only: lifts the real MMX PMULH*W encodings (no 0x66 prefix: 0x66 selects the XMM form)
// and prints/asserts the emitted code.
func TestProbeMmxMulHigh(t *testing.T) {
	cases := []struct {
		name string
		ymm  bool
		hex  string
		want []string
	}{
		{"pmulhuw mm0,mm1", false, "0fe4c1", []string{"ldr d16, [x5, #752]", "ldr d17, [x5, #760]", "umull v18.4s, v16.4h, v17.4h", "uzp2 v16.8h, v18.8h, v18.8h", "str d16, [x5, #752]"}},
		{"pmulhuw mm1,mm1 alias", false, "0fe4c9", []string{"ldr d16, [x5, #760]", "ldr d17, [x5, #760]", "umull v18.4s, v16.4h, v17.4h", "uzp2 v16.8h, v18.8h, v18.8h", "str d16, [x5, #760]"}},
		{"pmulhuw mm0,[rax]", false, "0fe400", []string{"ldr d16, [x5, #752]", "ldr d17, [x28, x16]", "umull v18.4s, v16.4h, v17.4h", "uzp2 v16.8h, v18.8h, v18.8h", "str d16, [x5, #752]"}},
		{"pmulhuw mm7,[rax]", false, "0fe438", []string{"ldr d16, [x5, #808]", "ldr d17, [x28, x16]", "umull v18.4s, v16.4h, v17.4h", "uzp2 v16.8h, v18.8h, v18.8h", "str d16, [x5, #808]"}},
		{"pmulhw mm0,mm1", false, "0fe5c1", []string{"ldr d16, [x5, #752]", "ldr d17, [x5, #760]", "smull v18.4s, v16.4h, v17.4h", "uzp2 v16.8h, v18.8h, v18.8h", "str d16, [x5, #752]"}},
		{"pmulhw mm1,mm1 alias", false, "0fe5c9", []string{"smull v18.4s, v16.4h, v17.4h", "uzp2 v16.8h, v18.8h, v18.8h", "str d16, [x5, #760]"}},
		{"pmulhuw mm0,mm1 ymmfn", true, "0fe4c1", []string{"stp q16, q17, [sp, #-32]!", "ldr d16, [x5, #752]", "uzp2 v16.8h, v18.8h, v18.8h", "str d16, [x5, #752]", "ldp q16, q17, [sp], #32"}},
		{"sse pmulhuw xmm0,xmm1 unaffected", false, "660fe4c1", []string{"umull v20.4s, v0.4h, v1.4h", "uzp2 v0.8h, v20.8h, v21.8h"}},
	}
	for _, tc := range cases {
		lines := liftBlockIn(t, tc.ymm, tc.hex)
		t.Logf("== %s ==\n%s", tc.name, strings.Join(lines[0], "\n"))
		forbid(t, tc.name, lines[0], "uzp2 v16.4h")
		requireInOrder(t, tc.name, lines[0], tc.want...)
	}
}

// TestWriteEmittedProbe writes the real emitted MMX blocks as standalone functions for an
// out-of-process bare-metal execution harness.
func TestWriteEmittedProbe(t *testing.T) {
	cases := []struct {
		name string
		ymm  bool
		hex  string
	}{
		{"huw_rr", false, "0fe4c1"},
		{"huw_alias", false, "0fe4c9"},
		{"huw_mem", false, "0fe400"},
		{"huw_mem7", false, "0fe438"},
		{"hw_rr", false, "0fe5c1"},
		{"hw_alias", false, "0fe5c9"},
		{"huw_ymm", true, "0fe4c1"},
		{"hw_mem", false, "0fe500"},
		{"hw_mem7", false, "0fe538"},
		{"hw_ymm", true, "0fe5c1"},
	}
	var b strings.Builder
	b.WriteString(".text\n")
	for i, tc := range cases {
		lines := liftBlockIn(t, tc.ymm, tc.hex)
		fmt.Fprintf(&b, "// %s\n.globl p%d\np%d:\n", tc.name, i, i)
		for _, ln := range lines[0] {
			b.WriteString(ln + "\n")
		}
		b.WriteString("    ret\n")
	}
	out := filepath.Join("..", "..", "probe_emitted.s")
	if err := os.WriteFile(out, []byte(b.String()), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Logf("wrote %s (%d bytes)", out, b.Len())
}
