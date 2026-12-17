package lifter

import (
	"encoding/hex"
	"strings"
	"testing"

	"ps4-recomp/pkg/disasm"

	"golang.org/x/arch/x86/x86asm"
)

func liftHexWithLifter(t *testing.T, l *Arm64Lifter, hexInst string) []string {
	t.Helper()
	b, err := hex.DecodeString(hexInst)
	if err != nil {
		t.Fatalf("bad hex %q: %v", hexInst, err)
	}
	inst, err := x86asm.Decode(b, 64)
	if err != nil {
		t.Fatalf("decode %s: %v", hexInst, err)
	}
	fn := &disasm.Function{
		EntryAddr: 0x1000,
		EndAddr:   0x2000,
		Blocks:    map[uint64]*disasm.BasicBlock{0x1000: {StartAddr: 0x1000}},
	}
	lines, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1000, Inst: inst}, 0x1000+uint64(inst.Len), fn, nil)
	if err != nil {
		t.Fatalf("lift %s: %v", inst, err)
	}
	return lines
}

func TestSimdFlagsDefaultOff(t *testing.T) {
	l := NewArm64Lifter(nil)
	if l.SimdMovmsk() || l.NoNoopMov() || l.MemOperandScratch() {
		t.Fatalf("expected new simd flags default off")
	}
	l.SetSimdMovmsk(true)
	l.SetNoNoopMov(true)
	l.SetMemOperandScratch(true)
	c := l.Clone()
	if !c.SimdMovmsk() || !c.NoNoopMov() || !c.MemOperandScratch() {
		t.Fatalf("expected Clone() to preserve simd flags")
	}
}

func TestSimdMovmsk(t *testing.T) {
	// movmskps eax, xmm0 (0f 50 c0)
	lOff := NewArm64Lifter(nil)
	offXmm := strings.Join(liftHexWithLifter(t, lOff, "0f50c0"), "\n")
	if !strings.Contains(offXmm, "umov w16, v0.s[0]") {
		t.Fatalf("expected scalar umov lowering when simdMovmsk=false, got:\n%s", offXmm)
	}

	lOn := NewArm64Lifter(nil)
	lOn.SetSimdMovmsk(true)
	onXmm := strings.Join(liftHexWithLifter(t, lOn, "0f50c0"), "\n")
	if !strings.Contains(onXmm, "cmlt v28.4s, v0.4s, #0") || !strings.Contains(onXmm, "and w16, w16, #0xf") {
		t.Fatalf("expected NEON bit-pack lowering for xmm when simdMovmsk=true, got:\n%s", onXmm)
	}

	// vmovmskps eax, ymm0 (c5 fc 50 c0)
	onYmm := strings.Join(liftHexWithLifter(t, lOn, "c5fc50c0"), "\n")
	if !strings.Contains(onYmm, "uzp1 v28.8h, v28.8h, v29.8h") || !strings.Contains(onYmm, "and w16, w16, #0xff") {
		t.Fatalf("expected NEON bit-pack lowering for ymm when simdMovmsk=true, got:\n%s", onYmm)
	}
}

func TestNoNoopMov(t *testing.T) {
	// vaddss xmm0, xmm0, xmm1 (c5 fa 58 c1): D == S1
	lOff := NewArm64Lifter(nil)
	offSame := strings.Join(liftHexWithLifter(t, lOff, "c5fa58c1"), "\n")
	if !strings.Contains(offSame, "mov v0.16b, v0.16b") {
		t.Fatalf("expected noop mov when noNoopMov=false, got:\n%s", offSame)
	}

	lOn := NewArm64Lifter(nil)
	lOn.SetNoNoopMov(true)
	onSame := strings.Join(liftHexWithLifter(t, lOn, "c5fa58c1"), "\n")
	if strings.Contains(onSame, "mov v0.16b, v0.16b") {
		t.Fatalf("expected no noop mov when noNoopMov=true, got:\n%s", onSame)
	}

	// vaddss xmm0, xmm1, xmm2 (c5 f2 58 c2): D != S1, must keep mov
	onDiff := strings.Join(liftHexWithLifter(t, lOn, "c5f258c2"), "\n")
	if !strings.Contains(onDiff, "mov v0.16b, v1.16b") {
		t.Fatalf("expected mov v0.16b, v1.16b when D != S1, got:\n%s", onDiff)
	}
}
