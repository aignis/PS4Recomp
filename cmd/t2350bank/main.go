package main

import (
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/arch/x86/x86asm"
	"os"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/lifter"
	"strings"
)

func must(e error) {
	if e != nil {
		panic(e)
	}
}
func decode(start uint64, raw []byte) *disasm.Function {
	f := &disasm.Function{EntryAddr: start, Blocks: map[uint64]*disasm.BasicBlock{}}
	for pos := 0; pos < len(raw); {
		in, e := x86asm.Decode(raw[pos:], 64)
		must(e)
		pc := start + uint64(pos)
		f.BlockOrder = append(f.BlockOrder, pc)
		f.Blocks[pc] = &disasm.BasicBlock{StartAddr: pc, Insts: []disasm.Instruction{{Address: pc, Inst: in}}}
		pos += in.Len
	}
	return f
}
func emit(f *disasm.Function, known map[uint64]bool) string {
	l := lifter.NewArm64Lifter(known)
	var lines []string
	for _, pc := range f.BlockOrder {
		l.ResetFlags()
		lines = append(lines, fmt.Sprintf("L_fn_0x%x_loc_0x%x:", f.EntryAddr, pc))
		i := f.Blocks[pc].Insts[0]
		var e error
		lines, e = l.LiftInstructionToBuf(i, pc+uint64(i.Inst.Len), f, lines)
		must(e)
		lines = append(lines, l.EndBlock(i)...)
	}
	return strings.ReplaceAll(strings.Join(lines, "\n"), "L_tso_", fmt.Sprintf("L_tso_fn%x_", f.EntryAddr)) + "\n"
}
func main() {
	var rows []map[string]interface{}
	for _, prod := range []string{"01d8", "4801d8", "6601d8", "00d8", "11d8", "19d8"} {
		for _, body := range []string{"c3", "7a0383c001c3", "eb0083c001c3", "83c001c3", "9f83c001c3", "89c3c3", "85c0c3", "85c083c001c3", "8b0783c001c3", "0f9ac183c001c3", "0f4ad883c001c3"} {
			a, e := hex.DecodeString(prod)
			must(e)
			b, e := hex.DecodeString(body)
			must(e)
			tail, _ := hex.DecodeString("9c5a488907")
			call := []byte{0xe8, 0, 0, 0, 0}
			binary.LittleEndian.PutUint32(call[1:], uint32(len(tail)+2))
			start := uint64(0x10000 + len(rows)*0x1000)
			entry := start + uint64(len(a)+len(call)+len(tail)+2)
			callerBytes := append(append(append([]byte{}, a...), call...), tail...)
			caller := decode(start, callerBytes)
			callee := decode(entry, b)
			fs := map[uint64]*disasm.Function{start: caller, entry: callee}
			known := map[uint64]bool{entry: true}
			raw := append(append(append([]byte{}, callerBytes...), 0xeb, byte(len(b))), b...)
			row := map[string]interface{}{"name": prod + "-call-" + body, "hex": hex.EncodeToString(raw)}
			for _, mode := range []string{"off", "on"} {
				proofs := map[uint64]disasm.CallBoundaryProof{}
				if mode == "on" {
					proofs[start+uint64(len(a))] = disasm.CallBoundaryProof{Witness: "T2350 mapped directed bank; not production", ReturnStoreSafe: true, EntryHooksSafe: true, AsyncObservationSafe: true, ContextIdentityStable: true, AllEntryPathsCovered: true, UnobservedPF: true, UnobservedAF: true}
				}
				ds := disasm.AnalyzeWitnessedDirectCallFlags(fs, proofs)
				r := disasm.DirectCallReport{}
				for _, d := range ds {
					r.DirectCalls++
					if d.CandidatePF {
						r.OverwritesPF++
					}
					if d.CandidateAF {
						r.OverwritesAF++
					}
					if d.AppliedPF {
						r.AppliedPF++
					}
					if d.AppliedAF {
						r.AppliedAF++
					}
				}
				row[mode+"_report"] = r
				row[mode] = emit(caller, known) + fmt.Sprintf("b L_done_%x\n_fn_0x%x:\nstr x30,[sp,#-16]!\n", entry, entry) + emit(callee, known) + fmt.Sprintf("L_done_%x:\n", entry)
				if body == "c3" {
					row[mode] = emit(caller, known) + fmt.Sprintf("b L_done_%x\n_fn_0x%x:\nb bridge_real\nL_done_%x:\n", entry, entry, entry)
				}
			}
			rows = append(rows, row)
		}
	}
	b, e := json.MarshalIndent(rows, "", "  ")
	must(e)
	must(os.WriteFile(os.Args[1], b, 0644))
}
