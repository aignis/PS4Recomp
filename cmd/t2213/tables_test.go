package main

import (
	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
	"reflect"
	"strings"
	"testing"
)

func TestSavedTables(t *testing.T) {
	raw := `_fn_0x10:
    // 0x10: JMP RAX
    b.lo L_fn_0x10_outside_0x10
    b.hs L_fn_0x10_outside_0x10
    movz x16, #0x20, lsl #0
    eor x16, x16, x0
    cbz x16, L_fn_0x10_loc_0x20
    movz x16, #0x18, lsl #0
    eor x16, x16, x0
    cbz x16, L_fn_0x10_loc_0x18
    b L_fn_0x10_not_local_0x10
L_fn_0x10_outside_0x10:
L_fn_0x10_not_local_0x10:
`
	makefn := func() map[uint64]*disasm.Function {
		return map[uint64]*disasm.Function{0x10: {EntryAddr: 0x10, EndAddr: 0x30, Blocks: map[uint64]*disasm.BasicBlock{0x10: {Insts: []disasm.Instruction{{Address: 0x10, Inst: x86asm.Inst{Op: x86asm.JMP, Args: x86asm.Args{x86asm.RAX}}}}}, 0x18: {}, 0x20: {}}}}
	}
	f := makefn()
	rows, e := restoreJumpTables([]byte(raw), f)
	if e != nil {
		t.Fatal(e)
	}
	if len(rows) != 1 || !reflect.DeepEqual(f[0x10].JumpTables[0x10], []uint64{0x20, 0x18}) {
		t.Fatal(rows)
	}
	for _, pair := range [][2]string{{"#0x20", "#0x21"}, {"loc_0x20", "loc_0x21"}, {"cbz x16, L_fn_0x10_loc_0x20", "cbz x16, L_fn_0x11_loc_0x20"}, {"b.hs L_fn_0x10_outside_0x10", ""}, {"eor x16, x16, x0", ""}, {"movz x16, #0x20, lsl #0", "movk x16, #0x20, lsl #0"}} {
		if _, e := restoreJumpTables([]byte(strings.ReplaceAll(raw, pair[0], pair[1])), makefn()); e == nil {
			t.Fatal("accepted mutation", pair)
		}
	}
	f = makefn()
	f[0x10].Blocks[0x10].Insts[0].Inst.Op = x86asm.CALL
	if _, e := restoreJumpTables([]byte(raw), f); e == nil {
		t.Fatal("accepted CALL")
	}
	if _, e := restoreJumpTables([]byte(raw+raw), makefn()); e == nil {
		t.Fatal("accepted duplicate")
	}
}
