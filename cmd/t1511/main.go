package main

import (
	"debug/elf"
	"encoding/json"
	"fmt"
	"os"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/elfloader"
	"ps4-recomp/pkg/emitter"
	"ps4-recomp/pkg/lifter"
	"strconv"
	"strings"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	img, e := os.ReadFile(os.Args[1])
	must(e)
	knownBytes, e := os.ReadFile(os.Args[2])
	must(e)
	known := map[uint64]bool{}
	for _, s := range strings.Fields(string(knownBytes)) {
		v, e := strconv.ParseUint(s, 16, 64)
		must(e)
		known[v] = true
	}
	entry, end := uint64(0x7b330), uint64(0x8132a)
	loaded := &elfloader.LoadedELF{MemoryImage: img, ExecRanges: []elfloader.AddrRange{{Start: 0, End: 0x1cf4000}}, FuncBounds: []elfloader.AddrRange{{Start: entry, End: end}}, UnwindRanges: []elfloader.AddrRange{{Start: entry, End: end}}, SymbolByAddr: map[uint64]elfloader.Symbol{}, Sections: map[string]*elf.Section{}}
	d, e := disasm.NewDisassembler(loaded)
	must(e)
	fn, _, e := d.DisasmFunction(entry)
	must(e)
	for _, b := range fn.Blocks {
		for i := range b.Insts {
			b.Insts[i].SkipFlags = false
			b.Insts[i].CarryDead = false
			b.Insts[i].OverflowDead = false
		}
	}
	if os.Getenv("ME1_DEAD_FLAGS_PILOT") == "1" {
		must(disasm.ApplyDeadFlagsPilot(fn))
	}
	d.Functions[entry] = fn
	b, e := json.MarshalIndent(fn, "", "  ")
	must(e)
	must(os.MkdirAll(os.Args[3], 0755))
	must(os.WriteFile(os.Args[3]+"/cfg.json", b, 0644))
	em := emitter.NewAsmEmitter(loaded, d, lifter.NewArm64Lifter(known))
	_, e = em.EmitChunkedAsm(os.Args[3], 0)
	must(e)
	fmt.Printf("function=%#x end=%#x blocks=%d targets=%#x\n", fn.EntryAddr, fn.EndAddr, len(fn.Blocks), fn.JumpTables)
}
