package disasm

import (
	"encoding/binary"
	"golang.org/x/arch/x86/x86asm"
	"testing"
)

// A masked switch can use holes whose table words are not valid targets.
// The first hole must not stop recovery before the later reachable entries.
func TestSparseMaskTable(t *testing.T) {
	for _, mask := range []byte{1, 3, 5, 6, 9, 10, 15} {
		for _, linear := range []bool{false, true} {
			a := newAsm(0x600, 0x100)
			for i := range a.img {
				a.img[i] = 0x90
			}
			lea := a.put(0x48, 0x8d, 0x0d, 0, 0, 0, 0)
			a.put(0x83, 0xe0, mask)       // and eax,6
			a.put(0x48, 0x63, 0x04, 0x81) // movsxd rax,[rcx+rax*4]
			a.put(0x48, 0x01, 0xc8)
			jmp := a.put(0xff, 0xe0)
			var targets []uint64
			for i := 0; i <= int(mask); i++ {
				if byte(i)&mask == byte(i) {
					at := uint64(0x140 + i*16)
					a.img[at] = 0xc3
					targets = append(targets, at)
				}
			}
			table := uint64(0x400)
			a.ripDisp(lea, 3, 7, table)
			for i := 0; i <= int(mask); i++ {
				target := uint64(0)
				if byte(i)&mask == byte(i) {
					target = uint64(0x140 + i*16)
				}
				binary.LittleEndian.PutUint32(a.img[table+uint64(i)*4:], uint32(int32(int64(target)-int64(table))))
			}
			loaded := unwoundFunc(a.img, 0x100, 0x300)
			if linear {
				loaded = sizedFunc(a.img, 0x100, 0x300)
			}
			fn := decodeOne(t, loaded, 0x100)
			wantTargets(t, fn, jmp, targets)
			for _, target := range fn.JumpTables[jmp] {
				if fn.Blocks[target] == nil {
					t.Fatalf("missing block %#x", target)
				}
			}
		}
	}

}

func TestSparseMaskDefinitionKilled(t *testing.T) {
	for _, code := range [][]byte{
		{0x83, 0xe0, 6, 0x83, 0xc0, 1}, // an add changes the masked value
		{0x83, 0xe0, 6, 0x89, 0xd8},    // a different source overwrites eax
	} {
		var window []Instruction
		for pc := 0; pc < len(code); {
			in, err := x86asm.Decode(code[pc:], 64)
			if err != nil {
				t.Fatal(err)
			}
			window = append(window, Instruction{Address: uint64(pc), Inst: in})
			pc += in.Len
		}
		if got := switchIndexMask(window, x86asm.RAX); got != 0 {
			t.Fatalf("obsolete mask survived: %d", got)
		}
	}
}
func BenchmarkSparseMaskBound(b *testing.B) {
	in, err := x86asm.Decode([]byte{0x83, 0xe0, 6}, 64)
	if err != nil {
		b.Fatal(err)
	}
	window := []Instruction{{Inst: in}}
	b.ReportAllocs()
	for b.Loop() {
		n, _, _ := switchTableCountKill(window, x86asm.RAX)
		if n != 7 {
			b.Fatal(n)
		}
		if switchIndexMask(window, x86asm.RAX) != 6 {
			b.Fatal("mask")
		}
	}
}

func TestSparseMaskRejectsPartialIndex(t *testing.T) {
	for _, code := range [][]byte{{0x66, 0x83, 0xe0, 6}, {0x80, 0xe4, 6}} {
		in, e := x86asm.Decode(code, 64)
		if e != nil {
			t.Fatal(e)
		}
		window := []Instruction{{Inst: in}}
		n, _, _ := switchTableCountKill(window, x86asm.RAX)
		if n != 0 || switchIndexMask(window, x86asm.RAX) != 0 {
			t.Fatal("partial-register mask bounded the full index")
		}
	}
}
