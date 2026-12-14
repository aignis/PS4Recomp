package disasm

import (
	"testing"

	"golang.org/x/arch/x86/x86asm"
)

func mustDecodeTest(t *testing.T, b []byte) x86asm.Inst {
	t.Helper()
	inst, err := Decode(b)
	if err != nil {
		t.Fatalf("Decode(%x): %v", b, err)
	}
	return inst
}

func TestAnalyzeCallEflagsLiveness_KillsAndProtectsLiveIn(t *testing.T) {
	// caller (0x1000):
	//   0x1000: add eax, ebx       (01 D8, len 2) -> before call to normal callee, all dead
	//   0x1002: call 0x2000        (E8 F9 0F 00 00, len 5) -> normal callee
	//   0x1007: add ecx, edx       (01 D1, len 2) -> before call to live-in callee, PF must stay live!
	//   0x1009: call 0x3000        (E8 F2 1F 00 00, len 5) -> live-in PF callee
	//   0x100e: ret                (C3, len 1)
	// normalCallee (0x2000):
	//   0x2000: add eax, 1         (83 C0 01, len 3)
	//   0x2003: ret                (C3, len 1)
	// liveInCallee (0x3000):
	//   0x3000: jp +2              (7A 02, len 2) -> reads PF on entry!
	//   0x3002: ret                (C3, len 1)
	//   0x3004: ret                (C3, len 1)
	caller := &Function{
		EntryAddr:  0x1000,
		BlockOrder: []uint64{0x1000},
		Blocks: map[uint64]*BasicBlock{
			0x1000: {
				StartAddr: 0x1000,
				Insts: []Instruction{
					{Address: 0x1000, Inst: mustDecodeTest(t, []byte{0x01, 0xd8})},
					{Address: 0x1002, Inst: mustDecodeTest(t, []byte{0xe8, 0xf9, 0x0f, 0x00, 0x00})},
					{Address: 0x1007, Inst: mustDecodeTest(t, []byte{0x01, 0xd1})},
					{Address: 0x1009, Inst: mustDecodeTest(t, []byte{0xe8, 0xf2, 0x1f, 0x00, 0x00})},
					{Address: 0x100e, Inst: mustDecodeTest(t, []byte{0xc3})},
				},
			},
		},
	}
	normalCallee := &Function{
		EntryAddr:  0x2000,
		BlockOrder: []uint64{0x2000},
		Blocks: map[uint64]*BasicBlock{
			0x2000: {
				StartAddr: 0x2000,
				Insts: []Instruction{
					{Address: 0x2000, Inst: mustDecodeTest(t, []byte{0x83, 0xc0, 0x01})},
					{Address: 0x2003, Inst: mustDecodeTest(t, []byte{0xc3})},
				},
			},
		},
	}
	liveInCallee := &Function{
		EntryAddr:  0x3000,
		BlockOrder: []uint64{0x3000, 0x3002, 0x3004},
		Blocks: map[uint64]*BasicBlock{
			0x3000: {
				StartAddr: 0x3000,
				Insts:     []Instruction{{Address: 0x3000, Inst: mustDecodeTest(t, []byte{0x7a, 0x02})}},
			},
			0x3002: {
				StartAddr: 0x3002,
				Insts:     []Instruction{{Address: 0x3002, Inst: mustDecodeTest(t, []byte{0xc3})}},
			},
			0x3004: {
				StartAddr: 0x3004,
				Insts:     []Instruction{{Address: 0x3004, Inst: mustDecodeTest(t, []byte{0xc3})}},
			},
		},
	}
	funcs := map[uint64]*Function{
		0x1000: caller,
		0x2000: normalCallee,
		0x3000: liveInCallee,
	}
	isFunc := func(pc uint64) bool { return funcs[pc] != nil }

	protected := AnalyzeCallEflagsLiveness(funcs, isFunc)
	if protected != 1 {
		t.Fatalf("protected = %d, want 1", protected)
	}
	addBeforeNormal := caller.Blocks[0x1000].Insts[0]
	if !addBeforeNormal.ParityDead || !addBeforeNormal.AuxiliaryDead || !addBeforeNormal.CarryDead || !addBeforeNormal.SkipFlags {
		t.Fatalf("add before normal call should have all flags dead and SkipFlags=true: %+v", addBeforeNormal)
	}
	addBeforeLiveIn := caller.Blocks[0x1000].Insts[2]
	if addBeforeLiveIn.ParityDead {
		t.Fatalf("add before live-in PF callee must keep ParityDead=false")
	}
	if !addBeforeLiveIn.AuxiliaryDead || !addBeforeLiveIn.CarryDead {
		t.Fatalf("add before live-in PF callee should still have AF/CF dead: %+v", addBeforeLiveIn)
	}
	if addBeforeLiveIn.SkipFlags {
		t.Fatalf("add before live-in PF callee must keep SkipFlags=false")
	}
	addBeforeRet := normalCallee.Blocks[0x2000].Insts[0]
	if !addBeforeRet.ParityDead || !addBeforeRet.AuxiliaryDead || !addBeforeRet.CarryDead || !addBeforeRet.SkipFlags {
		t.Fatalf("add before RET should have all flags dead and SkipFlags=true: %+v", addBeforeRet)
	}
}

func TestAnalyzeCallEflagsLiveness_TailCallAndLiveOut(t *testing.T) {
	// caller (0x1000): calls 0x2000 and then checks CF (jb +2) -> 0x2000 has CF live-out!
	// tailCaller (0x2000): add eax, 1; jmp 0x3000 (tail-call to 0x3000) -> CF must stay live at tail-call!
	// leaf (0x3000): cmp eax, ebx; ret -> CF must stay live at RET because 0x2000 tail-calls it?
	// Wait: 0x3000's RET returns to 0x1000, and 0x2000's tail-call propagates liveOut[0x2000] to 0x2000's JMP.
	caller := &Function{
		EntryAddr:  0x1000,
		BlockOrder: []uint64{0x1000, 0x1007, 0x1009},
		Blocks: map[uint64]*BasicBlock{
			0x1000: {
				StartAddr: 0x1000,
				Insts: []Instruction{
					{Address: 0x1000, Inst: mustDecodeTest(t, []byte{0xe8, 0xfb, 0x0f, 0x00, 0x00})}, // call 0x2000
					{Address: 0x1005, Inst: mustDecodeTest(t, []byte{0x72, 0x02})},                   // jb 0x1009
				},
			},
			0x1007: {StartAddr: 0x1007, Insts: []Instruction{{Address: 0x1007, Inst: mustDecodeTest(t, []byte{0xc3})}}},
			0x1009: {StartAddr: 0x1009, Insts: []Instruction{{Address: 0x1009, Inst: mustDecodeTest(t, []byte{0xc3})}}},
		},
	}
	tailCaller := &Function{
		EntryAddr:  0x2000,
		BlockOrder: []uint64{0x2000},
		Blocks: map[uint64]*BasicBlock{
			0x2000: {
				StartAddr: 0x2000,
				Insts: []Instruction{
					{Address: 0x2000, Inst: mustDecodeTest(t, []byte{0x83, 0xc0, 0x01})},             // add eax, 1
					{Address: 0x2003, Inst: mustDecodeTest(t, []byte{0xe9, 0xf8, 0x0f, 0x00, 0x00})}, // jmp 0x3000
				},
			},
		},
	}
	leaf := &Function{
		EntryAddr:  0x3000,
		BlockOrder: []uint64{0x3000},
		Blocks: map[uint64]*BasicBlock{
			0x3000: {
				StartAddr: 0x3000,
				Insts: []Instruction{
					{Address: 0x3000, Inst: mustDecodeTest(t, []byte{0x39, 0xd8})}, // cmp eax, ebx
					{Address: 0x3002, Inst: mustDecodeTest(t, []byte{0xc3})},       // ret
				},
			},
		},
	}
	funcs := map[uint64]*Function{
		0x1000: caller,
		0x2000: tailCaller,
		0x3000: leaf,
	}
	isFunc := func(pc uint64) bool { return funcs[pc] != nil }
	AnalyzeCallEflagsLiveness(funcs, isFunc)

	if tailCaller.Blocks[0x2000].Insts[0].CarryDead {
		t.Fatalf("add before tail-call in function with live-out CF must keep CarryDead=false")
	}
	if !tailCaller.Blocks[0x2000].Insts[0].ParityDead {
		t.Fatalf("add before tail-call with only CF live-out should have ParityDead=true")
	}
}
