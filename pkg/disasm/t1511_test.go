package disasm

import (
	"debug/elf"
	"encoding/json"
	"fmt"
	"golang.org/x/arch/x86/x86asm"
	"os"
	"ps4-recomp/pkg/elfloader"
	"testing"
)

func TestT1511Evidence(t *testing.T) {
	root := os.Getenv("T1511_OUT")
	if root == "" {
		root = "V:/masseffect/me1-sw2/out/"
	}
	loaded, e := elfloader.LoadELF("V:/masseffect/UP0006-CUSA19500_00-METR000000000000-A0100-V0100/ME1/LTCG-BioGame.elf")
	if e != nil {
		t.Fatal(e)
	}
	img, e := os.ReadFile(root + "126-cpu-jumptable/guest_image.bin")
	if e != nil {
		t.Fatal(e)
	}
	loaded.MemoryImage = img
	var rows []struct {
		Function string
		Jump     uint64
		Context  [][]json.RawMessage
	}
	b, e := os.ReadFile(root + "126-jumptable-audit/contexts.json")
	if e != nil {
		t.Fatal(e)
	}
	if e = json.Unmarshal(b, &rows); e != nil {
		t.Fatal(e)
	}
	type R struct {
		Function string
		Jump     uint64
		Metadata ResolvedJumpTable
		OK       bool
	}
	out := []R{}
	d, e := NewDisassembler(loaded)
	if e != nil {
		t.Fatal(e)
	}
	for _, r := range rows {
		window := []Instruction{}
		for _, c := range r.Context {
			var pc uint64
			if e := json.Unmarshal(c[0], &pc); e != nil {
				t.Fatal(e)
			}
			in, e := Decode(img[pc:])
			if e != nil {
				t.Fatal(pc, e)
			}
			window = append(window, Instruction{Address: pc, Inst: in})
		}
		sw, ok := matchJumpTable(window, nil, nil, nil, 0)
		out = append(out, R{r.Function, r.Jump, sw, ok})
	}
	b, e = json.MarshalIndent(out, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(root+"127-cpu-jumptables/t1511/contexts-metadata.json", b, 0644); e != nil {
		t.Fatal(e)
	}
	const entry = uint64(0xb3f130)
	ex, ok := loaded.FuncExtent(entry)
	if !ok || ex.Start != entry || ex.End != 0xc8b013 {
		t.Fatal(ex)
	}
	_, _, e = d.DisasmFunction(entry)
	if e != nil {
		t.Fatal(e)
	}
	capBefore := append([]CapHitInfo{}, d.CapHitDetails...)
	// Use the existing size-bounded decoder; no production budget changes.
	loaded.SymbolByAddr[entry] = elfloader.Symbol{Name: "fn_b3f130", Address: entry, Size: ex.End - entry, Type: elf.STT_FUNC}
	dec, e := NewDisassembler(loaded)
	if e != nil {
		t.Fatal(e)
	}
	dec.SkipFlagLiveness = true
	fn, _, e := dec.DisasmFunction(entry)
	if e != nil {
		t.Fatal(e)
	}
	pcs := []uint64{}
	indirect := []uint64{}
	jumps := 0
	calls := 0
	directTargets := []uint64{}
	errors := []string{}
	ends := uint64(0)
	for pc := entry; pc < ex.End; {
		in, e := Decode(img[pc:])
		if e != nil || in.Len == 0 {
			t.Fatal(pc, e)
		}
		if pc+uint64(in.Len) > ex.End {
			t.Fatal("crosses extent", pc)
		}
		pcs = append(pcs, pc)
		if in.Op == x86asm.JMP {
			jumps++
			if rel, ok := in.Args[0].(x86asm.Rel); ok {
				directTargets = append(directTargets, uint64(int64(pc)+int64(in.Len)+int64(rel)))
			} else {
				indirect = append(indirect, pc)
			}
		}
		if isJcc(in.Op) {
			rel, ok := in.Args[0].(x86asm.Rel)
			if !ok {
				t.Fatal(pc)
			}
			directTargets = append(directTargets, uint64(int64(pc)+int64(in.Len)+int64(rel)))
		}
		if in.Op == x86asm.CALL {
			calls++
		}
		pc += uint64(in.Len)
		ends = pc
	}
	starts := map[uint64]bool{}
	for _, pc := range pcs {
		starts[pc] = true
	}
	for _, pc := range directTargets {
		if pc >= entry && pc < ex.End && !starts[pc] {
			errors = append(errors, fmt.Sprintf("non-boundary target %#x", pc))
		}
	}
	decoded := map[uint64]bool{}
	for _, bb := range fn.Blocks {
		for _, in := range bb.Insts {
			decoded[in.Address] = true
		}
	}
	missing := []uint64{}
	for _, pc := range pcs {
		if !decoded[pc] {
			missing = append(missing, pc)
		}
	}
	result := map[string]any{"entry": entry, "extent": ex, "bytes": ex.End - entry, "linear_end": ends, "instructions": len(pcs), "decoded_by_production_sized_path": len(decoded), "blocks": len(fn.Blocks), "indirect_jumps": indirect, "direct_jumps": jumps, "calls": calls, "tables": fn.JumpTables, "original_cap": capBefore, "sized_cap": dec.CapHits, "boundary_errors": errors, "not_in_sized_cfg": missing}
	b, e = json.MarshalIndent(result, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(root+"127-cpu-jumptables/t1511/cap.json", b, 0644); e != nil {
		t.Fatal(e)
	}
	b, e = json.Marshal(pcs)
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(root+"127-cpu-jumptables/t1511/cap-pcs.json", b, 0644); e != nil {
		t.Fatal(e)
	}
	if len(indirect) != 0 || len(errors) != 0 || len(missing) != 0 || dec.CapHits != 0 || ends != ex.End {
		t.Fatal("scope incomplete", len(indirect), len(errors), len(missing), dec.CapHits)
	}
}
