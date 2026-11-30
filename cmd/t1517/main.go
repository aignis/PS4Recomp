package main

import (
	"debug/elf"
	"os"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/elfloader"
	"ps4-recomp/pkg/emitter"
	"ps4-recomp/pkg/lifter"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	out := os.Args[1]
	must(os.MkdirAll(out, 0755))
	img := make([]byte, 0x210000)
	copy(img[0x100000:], []byte{0x48, 0xc7, 0xc0, 0x00, 0x00, 0x20, 0x00, 0xff, 0xd0, 0x48, 0xc7, 0xc0, 0x20, 0x00, 0x10, 0x00, 0xff, 0xe0})
	copy(img[0x100020:], []byte{0x48, 0x83, 0xc1, 2, 0xc3})
	copy(img[0x200000:], []byte{0x48, 0x83, 0xc3, 17, 0xc3})
	loaded := &elfloader.LoadedELF{MemoryImage: img, ExecRanges: []elfloader.AddrRange{{Start: 0x100000, End: 0x200005}}, Sections: map[string]*elf.Section{}, SymbolByAddr: map[uint64]elfloader.Symbol{}}
	d, e := disasm.NewDisassembler(loaded)
	must(e)
	for _, parts := range [][][2]uint64{{{0x100000, 0x100012}, {0x100020, 0x100025}}, {{0x200000, 0x200005}}} {
		fn := &disasm.Function{EntryAddr: parts[0][0], EndAddr: parts[len(parts)-1][1], Blocks: map[uint64]*disasm.BasicBlock{}, JumpTables: map[uint64][]uint64{}}
		for _, p := range parts {
			bb := &disasm.BasicBlock{StartAddr: p[0], EndAddr: p[1]}
			for pc := p[0]; pc < p[1]; {
				in, e := disasm.Decode(img[pc:])
				must(e)
				bb.Insts = append(bb.Insts, disasm.Instruction{Address: pc, Inst: in})
				pc += uint64(in.Len)
			}
			fn.Blocks[p[0]] = bb
			fn.BlockOrder = append(fn.BlockOrder, p[0])
		}
		d.Functions[fn.EntryAddr] = fn
	}
	l := lifter.NewArm64Lifter(map[uint64]bool{0x100000: true, 0x200000: true})
	must(l.ConfigureSafeDispatch(true))
	em := emitter.NewAsmEmitter(loaded, d, l)
	_, e = em.EmitChunkedAsm(out, 0)
	must(e)
	must(os.WriteFile(out+"/guest.bin", img, 0644))
}
