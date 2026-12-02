package lifter

import (
	"encoding/hex"
	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
	"strings"
	"testing"
)

func TestParityDeadPreservesAuxiliary(t *testing.T) {
	for _, h := range []string{"01d8", "39d8", "ffc0", "f7d8", "21d8", "d1e0"} {
		raw, _ := hex.DecodeString(h)
		inst, err := x86asm.Decode(raw, 64)
		if err != nil {
			t.Fatal(err)
		}
		var text [2]string
		l := NewArm64Lifter(nil)
		for i, dead := range []bool{false, true} {
			out, err := l.LiftInstructionToBuf(disasm.Instruction{Inst: inst, ParityDead: dead}, 0x1000, nil, nil)
			if err != nil {
				t.Fatal(err)
			}
			text[i] = strings.Join(out, "\n")
		}
		if !strings.Contains(text[0], "#0x9c]") || strings.Contains(text[1], "#0x9c]") {
			t.Fatalf("PF elimination %s: %v", h, text)
		}
		if strings.Contains(text[0], "#0x9d]") != strings.Contains(text[1], "#0x9d]") {
			t.Fatalf("AF lost %s", h)
		}
		out, err := l.LiftInstructionToBuf(disasm.Instruction{Inst: inst}, 0x1000, nil, nil)
		if err != nil || !strings.Contains(strings.Join(out, "\n"), "#0x9c]") {
			t.Fatal("dead state leaked to next instruction")
		}
	}
}
