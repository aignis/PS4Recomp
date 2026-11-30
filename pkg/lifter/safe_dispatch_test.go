package lifter

import (
	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
	"strings"
	"testing"
)

func TestSafeDispatchOptIn(t *testing.T) {
	fn := &disasm.Function{EntryAddr: 0x1000, EndAddr: 0x1100, Blocks: map[uint64]*disasm.BasicBlock{}}
	for _, code := range [][]byte{{0xff, 0xe0}, {0xff, 0x20}, {0xff, 0xd0}, {0xff, 0x10}, {0xc3}, {0x48, 0x01, 0xd8}} {
		in, e := x86asm.Decode(code, 64)
		if e != nil {
			t.Fatal(e)
		}
		inst := disasm.Instruction{Address: 0x1008, Inst: in, SkipFlags: true, CarryDead: true, OverflowDead: true}
		a, b := NewArm64Lifter(nil), NewArm64Lifter(nil)
		if e = b.ConfigureSafeDispatch(false); e != nil {
			t.Fatal(e)
		}
		x, e := a.LiftInstructionToBuf(inst, 0x1008+uint64(in.Len), fn, nil)
		if e != nil {
			t.Fatal(e)
		}
		y, e := b.LiftInstructionToBuf(inst, 0x1008+uint64(in.Len), fn, nil)
		if e != nil || strings.Join(x, "\n") != strings.Join(y, "\n") {
			t.Fatal("OFF changed", e)
		}
		c := NewArm64Lifter(nil)
		if e = c.ConfigureSafeDispatch(true); e != nil {
			t.Fatal(e)
		}
		if !c.Clone().SafeDispatchEnabled() {
			t.Fatal("clone lost safe ABI")
		}
		c.currentFn = fn
		c.cpol = carryAdd
		z, e := c.LiftInstructionToBuf(inst, 0x1008+uint64(in.Len), fn, nil)
		if e != nil {
			t.Fatal(e)
		}
		out := strings.Join(z, "\n")
		if in.Op == x86asm.JMP {
			if !strings.Contains(out, "b _lift_safe_jump_live") || strings.Contains(out, "ldr x30, [sp], #16") || !strings.Contains(out, "cfinv") {
				t.Fatal(out)
			}
		}
		if in.Op == x86asm.CALL {
			if !strings.Contains(out, "bl _lift_safe_call") || !strings.Contains(out, "cfinv") || strings.Contains(out, "_recomp_indirect_call") {
				t.Fatal(out)
			}
		}
		if in.Op == x86asm.RET && !strings.Contains(out, "cfinv") {
			t.Fatal(out)
		}
		if in.Op == x86asm.ADD && !strings.Contains(out, "adds") {
			t.Fatal("safe mode dropped flags", out)
		}
		if c.ConfigureSafeDispatch(false) == nil {
			t.Fatal("live configuration accepted")
		}
	}
}

func TestSafeDispatchDirectEscapes(t *testing.T) {
	fn := &disasm.Function{EntryAddr: 0x1000, EndAddr: 0x1100, Blocks: map[uint64]*disasm.BasicBlock{}}
	for _, code := range [][]byte{{0xe9, 0xf3, 1, 0, 0}, {0xe8, 0xf3, 1, 0, 0}, {0x0f, 0x87, 0xf2, 1, 0, 0}} {
		in, e := x86asm.Decode(code, 64)
		if e != nil {
			t.Fatal(e)
		}
		l := NewArm64Lifter(nil)
		if e = l.ConfigureSafeDispatch(true); e != nil {
			t.Fatal(e)
		}
		lines, e := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1008, Inst: in}, 0x1008+uint64(in.Len), fn, nil)
		if e != nil {
			t.Fatal(e)
		}
		s := strings.Join(lines, "\n")
		if strings.Contains(s, "_recomp_indirect") || !strings.Contains(s, "_lift_safe_") {
			t.Fatal(s)
		}
	}
}
