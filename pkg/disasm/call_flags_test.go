package disasm

import (
	"encoding/hex"
	"golang.org/x/arch/x86/x86asm"
	"testing"
)

func callFixture(t *testing.T, body string) (map[uint64]*Function, *Instruction) {
	t.Helper()
	raw, _ := hex.DecodeString("01d8e8f90f00009c5ac3")
	makeFn := func(start uint64, raw []byte) *Function {
		f := &Function{EntryAddr: start, Blocks: map[uint64]*BasicBlock{}}
		for pos := 0; pos < len(raw); {
			in, e := x86asm.Decode(raw[pos:], 64)
			if e != nil {
				t.Fatal(e)
			}
			pc := start + uint64(pos)
			f.BlockOrder = append(f.BlockOrder, pc)
			f.Blocks[pc] = &BasicBlock{StartAddr: pc, Insts: []Instruction{{Address: pc, Inst: in}}}
			pos += in.Len
		}
		return f
	}
	caller := makeFn(0x1000, raw)
	b, _ := hex.DecodeString(body)
	callee := makeFn(0x2000, b)
	return map[uint64]*Function{0x1000: caller, 0x2000: callee}, &caller.Blocks[0x1000].Insts[0]
}
func TestDirectCallFlags(t *testing.T) {
	for _, tt := range []struct {
		name, body string
		pf, af     bool
	}{
		{"overwrite", "83c001c3", true, true}, {"read_input", "9f83c001c3", false, false},
		{"transmit_input", "89c3c3", false, false}, {"partial", "85c0c3", true, false},
		{"partial_then_kill", "85c083c001c3", true, true}, {"unknown", "0f05c3", false, false},
		{"privileged", "0f22d883c001c3", false, false},
		{"memory_exception", "8b0783c001c3", false, false}, {"indirect", "ffe0", false, false},
		{"conditional_reader", "7a0383c001c3", false, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			fs, p := callFixture(t, tt.body)
			r := AnalyzeDirectCallFlags(fs, DirectCallContract{})
			if p.ParityDead || p.AuxiliaryDead || r.AppliedPF != 0 || r.AppliedAF != 0 {
				t.Fatal("default entry barrier lost", r)
			}
			r = AnalyzeDirectCallFlags(fs, DirectCallContract{true})
			if p.ParityDead != tt.pf || p.AuxiliaryDead != tt.af {
				t.Fatalf("PF=%v AF=%v want %v/%v report=%+v", p.ParityDead, p.AuxiliaryDead, tt.pf, tt.af, r)
			}
			AnalyzeDirectCallFlags(fs, DirectCallContract{})
			if p.ParityDead || p.AuxiliaryDead {
				t.Fatal("contract leaked")
			}
		})
	}
}
func TestDirectCallThunkAndMixed(t *testing.T) {
	fs, p := callFixture(t, "e9fb0f0000")
	g := *fs[0x2000]
	g.EntryAddr = 0x3000
	g.BlockOrder = []uint64{0x3000}
	g.Blocks = map[uint64]*BasicBlock{0x3000: {StartAddr: 0x3000, Insts: []Instruction{{Address: 0x3000, Inst: x86asm.Inst{Op: x86asm.ADD}}}}}
	fs[0x3000] = &g
	AnalyzeDirectCallFlags(fs, DirectCallContract{true})
	if !p.ParityDead || !p.AuxiliaryDead {
		t.Fatal("known thunk")
	}
	delete(fs, 0x3000)
	AnalyzeDirectCallFlags(fs, DirectCallContract{true})
	if p.ParityDead || p.AuxiliaryDead {
		t.Fatal("unknown thunk")
	}
	fs, p = callFixture(t, "ffe0")
	fs[0x2000].JumpTables = map[uint64][]uint64{0x2000: {0x2000, 0x9000}}
	AnalyzeDirectCallFlags(fs, DirectCallContract{true})
	if p.ParityDead || p.AuxiliaryDead {
		t.Fatal("mixed")
	}
}
