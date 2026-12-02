package main

import (
	"crypto/sha256"
	"debug/elf"
	"encoding/json"
	"fmt"
	"os"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/elfloader"
	"slices"
	"strconv"
)

type Input struct {
	Entry  uint64
	Source string
	Labels []uint64
}
type Result struct {
	Entry   uint64
	Source  string
	End     uint64
	Bounds  string
	Ceiling uint64
	Unwind  *elfloader.AddrRange
	Blocks  int
	Tables  map[uint64][]uint64
	Missing map[uint64][]uint64
	Error   string
	Cap     int
}

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func main() {
	loaded, e := elfloader.LoadELF(os.Args[1])
	must(e)
	img, e := os.ReadFile(os.Args[2])
	must(e)
	fmt.Printf("unwind=%d image=%x loaded=%x\n", len(loaded.FuncBounds), sha256.Sum256(img), sha256.Sum256(loaded.MemoryImage))
	loaded.MemoryImage = img
	var inputs []Input
	b, e := os.ReadFile(os.Args[3])
	must(e)
	must(json.Unmarshal(b, &inputs))
	for _, in := range inputs {
		loaded.Symbols = append(loaded.Symbols, elfloader.Symbol{Name: fmt.Sprintf("fn_%x", in.Entry), Address: in.Entry, Type: elf.STT_FUNC})
	}
	entries := make([]uint64, 0, len(inputs))
	for _, in := range inputs {
		entries = append(entries, in.Entry)
	}
	slices.Sort(entries)
	d, e := disasm.NewDisassembler(loaded)
	must(e)
	d.SkipFlagLiveness = true
	out, e := os.Create(os.Args[4])
	must(e)
	defer out.Close()
	enc := json.NewEncoder(out)
	missing := 0
	for i, in := range inputs {
		dec := d.Clone()
		fn, _, err := dec.DisasmFunction(in.Entry)
		r := Result{Entry: in.Entry, Source: in.Source, Missing: map[uint64][]uint64{}, Cap: dec.CapHits}
		if err != nil {
			r.Error = err.Error()
		} else {
			r.End = fn.EndAddr
			r.Ceiling = loaded.CodeCeiling(in.Entry)
			if n, ok := slices.BinarySearch(entries, in.Entry); ok && n+1 < len(entries) && (r.Ceiling == 0 || entries[n+1] < r.Ceiling) {
				r.Ceiling = entries[n+1]
			}
			if ex, ok := loaded.FuncExtent(in.Entry); ok {
				r.Unwind = &ex
			}
			r.Blocks = len(fn.Blocks)
			r.Tables = fn.JumpTables
			r.Bounds = "next unwind entry"
			if ex, ok := loaded.FuncExtent(in.Entry); ok && ex.Start == in.Entry {
				r.Bounds = "unwind extent"
			}
			labels := map[uint64]bool{}
			for _, a := range in.Labels {
				labels[a] = true
			}
			for pc, ts := range fn.JumpTables {
				for _, t := range ts {
					if !labels[t] {
						r.Missing[pc] = append(r.Missing[pc], t)
						missing++
					}
				}
			}
		}
		must(enc.Encode(r))
		if i%2000 == 0 {
			fmt.Printf("scanned=%d/%d missing=%d entry=%s\n", i, len(inputs), missing, strconv.FormatUint(in.Entry, 16))
		}
	}
	fmt.Printf("done functions=%d missing=%d\n", len(inputs), missing)
}
