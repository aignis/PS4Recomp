package lifter

import (
	"encoding/hex"
	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
	"strings"
	"testing"
)

func TestAuxiliaryAndParityIndependent(t *testing.T) {
	for _, h := range []string{"01d8", "39d8", "ffc0", "f7d8", "83c001"} {
		raw, _ := hex.DecodeString(h)
		inst, e := x86asm.Decode(raw, 64)
		if e != nil {
			t.Fatal(e)
		}
		l := NewArm64Lifter(nil)
		for _, af := range []bool{false, true} {
			for _, pf := range []bool{false, true} {
				out, e := l.LiftInstructionToBuf(disasm.Instruction{Inst: inst, AuxiliaryDead: af, ParityDead: pf}, 0x1000, nil, nil)
				if e != nil {
					t.Fatal(e)
				}
				s := strings.Join(out, "\n")
				if strings.Contains(s, "#0x9d]") == af || strings.Contains(s, "#0x9c]") == pf {
					t.Fatalf("%s AF=%v PF=%v: %s", h, af, pf, s)
				}
				if strings.Contains(s, "bl _recomp_guest_context_v2") == (af && pf) {
					t.Fatal("context lifetime", h, af, pf)
				}
			}
		}
		out, _ := l.LiftInstructionToBuf(disasm.Instruction{Inst: inst}, 0x1000, nil, nil)
		if !strings.Contains(strings.Join(out, "\n"), "#0x9d]") {
			t.Fatal("AF annotation leaked")
		}
	}
}
