// Directed differential fixtures; no guest corpus is read or regenerated.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/arch/x86/x86asm"
	"os"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/lifter"
	"strings"
)

func main() {
	var rows []map[string]interface{}
	// Consumers before/after a killing arithmetic op; aliases, widths, memory,
	// carry input and partial flag writers. Final PUSHFQ observes all defined flags.
	for _, producer := range []string{"01d8", "4801d8", "6601d8", "00d8", "29d8", "4829d8", "11d8", "19d8", "ffc0", "ffc8", "f7d8", "0107"} {
		for _, tail := range []string{"83c101", "9f83c101", "0f9ac183c201", "9c5e83c101", "9e83c101", "d1c083c101", "0f4ad883c101", "0f4bd883c101", "7a0383c101", "7b0383c101", "7a019f83c101", "b9020000009fe2fd83c101"} {
			raw, _ := hex.DecodeString(producer + tail + "9c5a488907")
			fn := &disasm.Function{EntryAddr: 0x1000, Blocks: map[uint64]*disasm.BasicBlock{}, BlockOrder: []uint64{0x1000}}
			b := &disasm.BasicBlock{StartAddr: 0x1000}
			fn.Blocks[0x1000] = b
			for pc, pos := uint64(0x1000), 0; pos < len(raw); {
				i, e := x86asm.Decode(raw[pos:], 64)
				if e != nil {
					panic(e)
				}
				b.Insts = append(b.Insts, disasm.Instruction{Address: pc, Inst: i})
				pc += uint64(i.Len)
				pos += i.Len
			}
			// Explicit RET only for conservative solver boundary; never emitted here.
			end := b.Insts[len(b.Insts)-1]
			endPC := end.Address + uint64(end.Inst.Len)
			b.Insts = append(b.Insts, disasm.Instruction{Address: endPC, Inst: x86asm.Inst{Op: x86asm.RET, Len: 1}})
			fn.Blocks = map[uint64]*disasm.BasicBlock{}
			fn.BlockOrder = nil
			for _, in := range b.Insts {
				fn.Blocks[in.Address] = &disasm.BasicBlock{StartAddr: in.Address, Insts: []disasm.Instruction{in}}
				fn.BlockOrder = append(fn.BlockOrder, in.Address)
			}
			row := map[string]interface{}{"name": producer + "-" + tail, "hex": hex.EncodeToString(raw)}
			for _, mode := range []string{"off", "on"} {
				if mode == "on" {
					disasm.AnalyzeParityLiveness(fn, nil)
				}
				l := lifter.NewArm64Lifter(nil)
				l.ResetFlags()
				var lines []string
				for _, pc := range fn.BlockOrder[:len(fn.BlockOrder)-1] {
					i := fn.Blocks[pc].Insts[0]
					l.ResetFlags()
					lines = append(lines, fmt.Sprintf("L_fn_0x1000_loc_0x%x:", pc))
					var e error
					lines, e = l.LiftInstructionToBuf(i, i.Address+uint64(i.Inst.Len), fn, lines)
					if e != nil {
						panic(e)
					}
					lines = append(lines, l.EndBlock(i)...)
				}
				row[mode] = strings.Join(lines, "\n") + "\n"
				if mode == "on" {
					af, pf := 0, 0
					for _, bb := range fn.Blocks {
						for _, in := range bb.Insts {
							if in.AuxiliaryDead {
								af++
							}
							if in.ParityDead {
								pf++
							}
						}
					}
					row["af_dead"] = af
					row["pf_dead"] = pf
				}
			}
			rows = append(rows, row)
		}
	}
	b, e := json.MarshalIndent(rows, "", "  ")
	if e != nil {
		panic(e)
	}
	if e = os.WriteFile(os.Args[1], b, 0644); e != nil {
		panic(e)
	}
}
