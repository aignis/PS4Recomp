package lifter

import (
	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
	"testing"
)

func TestSoftFlagsAdmission(t *testing.T) {
	l := NewArm64Lifter(nil)
	if l.ConfigureSoftFlags(true) == nil {
		t.Fatal("unsafe enable")
	}
	_ = l.ConfigureSafeDispatch(true)
	if e := l.ConfigureSoftFlags(true); e != nil {
		t.Fatal(e)
	}
	if !l.Clone().SoftFlagsEnabled() {
		t.Fatal("clone lost ABI")
	}
	if l.ConfigureSafeDispatch(false) == nil {
		t.Fatal("ABI disable")
	}
	for _, op := range []x86asm.Op{x86asm.SHLD, x86asm.VADDPS, x86asm.CMPSB, x86asm.XADD, x86asm.CMPXCHG, x86asm.FCMOVU} {
		if checkSoftFlags(x86asm.Inst{Op: op}) == nil {
			t.Fatal(op)
		}
	}
	i, e := disasm.Decode([]byte{0xf0, 0x48, 0x83, 0x01, 1})
	if e != nil {
		t.Fatal(e)
	}
	if checkSoftFlags(i) == nil {
		t.Fatal("LOCK admitted")
	}
	l.currentFn = &disasm.Function{}
	if l.ConfigureSoftFlags(false) == nil {
		t.Fatal("late configure")
	}
}
