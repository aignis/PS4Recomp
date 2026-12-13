package lifter

import (
	"encoding/hex"
	"strings"
	"testing"

	"ps4-recomp/pkg/disasm"

	"golang.org/x/arch/x86/x86asm"
)

func liftSingleWithYmmMask(t *testing.T, hexInst string, ymmMask uint16, useMask bool) []string {
	t.Helper()
	b, err := hex.DecodeString(hexInst)
	if err != nil {
		t.Fatalf("bad hex %q: %v", hexInst, err)
	}
	inst, err := x86asm.Decode(b, 64)
	if err != nil {
		t.Fatalf("decode %s: %v", hexInst, err)
	}
	l := NewArm64Lifter(nil)
	l.SetYmmMaskScratch(useMask)
	fn := &disasm.Function{
		EntryAddr: 0x1000,
		EndAddr:   0x2000,
		Blocks:    map[uint64]*disasm.BasicBlock{0x1000: {StartAddr: 0x1000}},
		UsesYmm:   ymmMask != 0,
		YmmMask:   ymmMask,
	}
	lines, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1000, Inst: inst}, 0x1000+uint64(inst.Len), fn, nil)
	if err != nil {
		t.Fatalf("lift %s: %v", inst, err)
	}
	return lines
}

func TestYmmMaskScratch(t *testing.T) {
	// cvtsd2ss xmm0, xmm1 (f2 0f 5a c1) uses v30 as scratch.
	const cvtsd2ss = "f20f5ac1"

	// 1. Default OFF: UsesYmm=true with only Y0 still spills q30.
	offLines := liftSingleWithYmmMask(t, cvtsd2ss, 1<<0, false)
	requireInOrder(t, "default off spills q30", offLines, "str q30, [sp, #-16]!", "ldr q30, [sp], #16")

	// 2. Flag ON with only Y0 used: v30 is free, no stack spill.
	onFreeLines := liftSingleWithYmmMask(t, cvtsd2ss, 1<<0, true)
	forbid(t, "mask on with Y0 only must not spill", onFreeLines, "str q...", "ldr q...", "stp q...", "ldp q...")
	if !strings.Contains(strings.Join(onFreeLines, "\n"), "v30.") {
		t.Fatalf("expected v30 scratch to remain v30, got:\n%s", strings.Join(onFreeLines, "\n"))
	}

	// 3. Flag ON with Y14+Y15 used (v30, v31): scratch v30 is renamed to v29, no stack spill.
	onRenameLines := liftSingleWithYmmMask(t, cvtsd2ss, (1<<14)|(1<<15), true)
	forbid(t, "mask on with Y14+Y15 must not spill", onRenameLines, "str q...", "ldr q...", "stp q...", "ldp q...", "mov v0.s[0], v30.s[0]")
	if !strings.Contains(strings.Join(onRenameLines, "\n"), "v29.") {
		t.Fatalf("expected v30 scratch to be renamed to v29, got:\n%s", strings.Join(onRenameLines, "\n"))
	}

	// 4. Flag ON with all Y0..Y15 used: no free v16..v31, falls back to [sp] spill.
	onFallbackLines := liftSingleWithYmmMask(t, cvtsd2ss, 0xffff, true)
	requireInOrder(t, "mask on with all YMMs falls back to q30 spill", onFallbackLines, "str q30, [sp, #-16]!", "ldr q30, [sp], #16")
}
