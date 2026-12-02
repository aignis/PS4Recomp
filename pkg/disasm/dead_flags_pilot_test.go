package disasm

import (
	"golang.org/x/arch/x86/x86asm"
	"testing"
)

func pilotDecode(t *testing.T, pc uint64, b []byte) Instruction {
	t.Helper()
	i, e := x86asm.Decode(b, 64)
	if e != nil {
		t.Fatal(e)
	}
	return Instruction{Address: pc, Inst: i}
}
func TestPilotAdmission(t *testing.T) {
	for _, a := range [][]byte{{0xff, 0xc1}, {0x48, 0xff, 0xc1}, {0xff, 0xc9}, {0x48, 0xff, 0xc9}} {
		for _, b := range [][]byte{{0x01, 0xda}, {0x29, 0xda}, {0x39, 0xda}, {0x85, 0xda}, {0x21, 0xda}, {0x09, 0xda}, {0x31, 0xda}, {0x48, 0x83, 0xc2, 0x30}, {0x48, 0x39, 0xc9}} {
			x := pilotDecode(t, 0x100, a)
			y := pilotDecode(t, 0x100+uint64(len(a)), b)
			if !pilotAdjacent(x, y) {
				t.Fatalf("valid rejected %v %v", x.Inst, y.Inst)
			}
		}
	}
	for _, b := range [][]byte{{0x0f, 0x90, 0xc0}, {0x0f, 0x94, 0xc0}, {0x11, 0xda}, {0x19, 0xda}, {0x9f}, {0x9c}, {0x74, 0}, {0x01, 0x1a}, {0xf7, 0xf1}, {0xe8, 0, 0, 0, 0}, {0xc3}, {0x0f, 0x0b}, {0xf0, 0x01, 0x1a}, {0x66, 0x01, 0xda}} {
		x := pilotDecode(t, 0x100, []byte{0xff, 0xc1})
		y := pilotDecode(t, 0x102, b)
		if pilotAdjacent(x, y) {
			t.Fatalf("barrier admitted %v", y.Inst)
		}
	}
	for _, a := range [][]byte{{0xff, 0x01}, {0x66, 0xff, 0xc1}, {0xfe, 0xc1}} {
		if pilotAdjacent(pilotDecode(t, 0x100, a), pilotDecode(t, 0x100+uint64(len(a)), []byte{0x01, 0xda})) {
			t.Fatal("narrow/memory producer admitted")
		}
	}
	a := pilotDecode(t, 0x100, []byte{0xff, 0xc1})
	b := pilotDecode(t, 0x103, []byte{0x01, 0xda})
	if pilotAdjacent(a, b) {
		t.Fatal("gap admitted")
	}
	b.Address = 0x102
	b.SkipFlags = true
	if pilotAdjacent(a, b) {
		t.Fatal("dead killer admitted")
	}
}
func TestPilotAtomicInventory(t *testing.T) {
	mk := func() *Function {
		f := &Function{EntryAddr: 0x7b330, EndAddr: 0x8132a, Blocks: map[uint64]*BasicBlock{}}
		for pc, k := range pilotPairs {
			n := int(k - pc)
			buf := []byte{0xff, 0xc1}
			if n == 3 {
				buf = []byte{0x48, 0xff, 0xc1}
			}
			f.Blocks[pc] = &BasicBlock{StartAddr: pc, Insts: []Instruction{pilotDecode(t, pc, buf), pilotDecode(t, k, []byte{0x01, 0xda})}}
		}
		return f
	}
	f := mk()
	if e := ApplyDeadFlagsPilot(f); e != nil {
		t.Fatal(e)
	}
	for _, b := range f.Blocks {
		if !b.Insts[0].SkipFlags || b.Insts[0].CarryDead || b.Insts[0].OverflowDead || b.Insts[1].SkipFlags {
			t.Fatal("wrong annotation")
		}
	}
	for _, mode := range []string{"missing", "leader", "reader", "unknown-function", "callback"} {
		t.Run(mode, func(t *testing.T) {
			f := mk()
			pc := uint64(0x7ccdd)
			k := pilotPairs[pc]
			switch mode {
			case "missing":
				delete(f.Blocks, pc)
			case "leader":
				f.Blocks[k] = &BasicBlock{StartAddr: k}
			case "reader":
				f.Blocks[pc].Insts[1] = pilotDecode(t, k, []byte{0x0f, 0x90, 0xc0})
			case "unknown-function":
				f.EntryAddr++
			case "callback":
				f.Blocks[pc].Insts[1] = pilotDecode(t, k, []byte{0xe8, 0, 0, 0, 0})
			}
			if ApplyDeadFlagsPilot(f) == nil {
				t.Fatal("invalid inventory accepted")
			}
			for _, b := range f.Blocks {
				for _, i := range b.Insts {
					if i.SkipFlags {
						t.Fatal("partial mutation")
					}
				}
			}
		})
	}
}
