package lifter

import (
	"strings"
	"testing"

	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
)

func mustDecodeLifter(t *testing.T, b []byte) x86asm.Inst {
	t.Helper()
	inst, err := disasm.Decode(b)
	if err != nil {
		t.Fatalf("Decode(%x): %v", b, err)
	}
	return inst
}

func TestCallEflagsDeadLifterOptimizations(t *testing.T) {
	l := NewArm64Lifter(map[uint64]bool{0x2000: true})
	l.SetEflagsCallDead(true)

	// 1. fpCompareFlags with ParityDead && AuxiliaryDead skips _recomp_guest_context_v2 and cset
	ucomiss := mustDecodeLifter(t, []byte{0x0f, 0x2e, 0xc1}) // ucomiss xmm0, xmm1
	outBase, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1000, Inst: ucomiss}, 0x1003, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(outBase, "\n"), "_recomp_guest_context_v2") {
		t.Fatalf("expected _recomp_guest_context_v2 in base ucomiss")
	}
	outDead, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1000, Inst: ucomiss, ParityDead: true, AuxiliaryDead: true}, 0x1003, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	joinedDead := strings.Join(outDead, "\n")
	if strings.Contains(joinedDead, "_recomp_guest_context_v2") || strings.Contains(joinedDead, "cset") {
		t.Fatalf("expected no guest_context/cset when PF/AF dead, got:\n%s", joinedDead)
	}
	if !strings.Contains(joinedDead, "axflag") {
		t.Fatalf("expected axflag in ucomiss, got:\n%s", joinedDead)
	}

	// 2. ADD with AuxiliaryDead omits eor w5
	addInst := mustDecodeLifter(t, []byte{0x01, 0xd8}) // add eax, ebx
	outAddBase, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1003, Inst: addInst}, 0x1005, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(outAddBase, "\n"), "eor w5,") {
		t.Fatalf("expected eor w5 in base add")
	}
	outAddDead, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1003, Inst: addInst, AuxiliaryDead: true, ParityDead: true}, 0x1005, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(outAddDead, "\n"), "eor w5,") {
		t.Fatalf("expected no eor w5 when AuxiliaryDead, got:\n%s", strings.Join(outAddDead, "\n"))
	}

	// 3. CALL and RET with CarryDead omit cfinv even when cpol == carryAdd
	callInst := mustDecodeLifter(t, []byte{0xe8, 0xf8, 0x0f, 0x00, 0x00}) // call 0x2000
	l.cpol = carryAdd
	outCallBase, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1005, Inst: callInst, CarryDead: false}, 0x100a, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(outCallBase, "\n"), "cfinv") {
		t.Fatalf("expected cfinv before CALL when CarryDead=false")
	}
	l.cpol = carryAdd
	outCallDead, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1005, Inst: callInst, CarryDead: true}, 0x100a, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(outCallDead, "\n"), "cfinv") {
		t.Fatalf("expected no cfinv before CALL when CarryDead=true")
	}

	retInst := mustDecodeLifter(t, []byte{0xc3})
	l.cpol = carryAdd
	outRetDead, err := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x100a, Inst: retInst, CarryDead: true}, 0x100b, nil, nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(strings.Join(outRetDead, "\n"), "cfinv") {
		t.Fatalf("expected no cfinv before RET when CarryDead=true")
	}
}
