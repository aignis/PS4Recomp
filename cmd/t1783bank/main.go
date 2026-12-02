// Test-only differential lowering fixture; never part of game emission.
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

func must(e error) {
	if e != nil {
		panic(e)
	}
}

var pcs = []uint64{0x7ccdd, 0x7d039, 0x7d411, 0x7d4c4, 0x7d6e9, 0x7d7a0, 0x7dccc, 0x7de74, 0x7e1fe, 0x7ea8f, 0x7f1f3, 0x7fc82, 0x80b5b, 0x812f2}

func decode(pc uint64, b []byte) disasm.Instruction {
	i, e := x86asm.Decode(b, 64)
	must(e)
	return disasm.Instruction{Address: pc, Inst: i}
}
func main() {
	image, e := os.ReadFile(os.Args[1])
	must(e)
	var out []map[string]interface{}
	for _, width := range []int{32, 64} {
		for _, dec := range []bool{false, true} {
			for _, op := range []byte{0x01, 0x29, 0x39, 0x85, 0x21, 0x09, 0x31} {
				for _, form := range []int{0, 1, 2} {
					alias := form == 1
					// Producer ECX/RCX; killer EDX/ECX (alias). Keep operand forms literal
					// so native bytes and the decoded/lowered pair share exactly one input.
					a := []byte{0xff, 0xc1}
					if dec {
						a[1] = 0xc9
					}
					b := []byte{op, 0xca}
					if alias {
						b[1] = 0xc9
					}
					if form == 2 {
						group := map[byte]byte{0x01: 0xc2, 0x29: 0xea, 0x39: 0xfa, 0x21: 0xe2, 0x09: 0xca, 0x31: 0xf2}
						if op == 0x85 {
							b = []byte{0xf7, 0xc2, 0xff, 0xff, 0xff, 0x7f}
						} else {
							b = []byte{0x83, group[op], 0x7f}
						}
					}
					pc := uint64(0x7ccdd)
					if width == 64 {
						a = append([]byte{0x48}, a...)
						b = append([]byte{0x48}, b...)
						pc = 0x7d039
					}
					fn := &disasm.Function{EntryAddr: 0x7b330, EndAddr: 0x8132a, Blocks: map[uint64]*disasm.BasicBlock{}}
					for _, p := range pcs {
						x := decode(p, image[p:])
						k := p + uint64(x.Inst.Len)
						y := decode(k, image[k:])
						fn.Blocks[p] = &disasm.BasicBlock{StartAddr: p, Insts: []disasm.Instruction{x, y}}
					}
					x := decode(pc, a)
					k := pc + uint64(x.Inst.Len)
					y := decode(k, b)
					fn.Blocks[pc] = &disasm.BasicBlock{StartAddr: pc, Insts: []disasm.Instruction{x, y}}
					row := map[string]interface{}{"pc": pc, "stop": k + uint64(y.Inst.Len), "hex": hex.EncodeToString(append(a, b...)), "name": fmt.Sprintf("w%d-dec%v-op%x-form%d", width, dec, op, form)}
					for _, mode := range []string{"off", "on"} {
						if mode == "on" {
							must(disasm.ApplyDeadFlagsPilot(fn))
						}
						l := lifter.NewArm64Lifter(nil)
						l.ResetFlags()
						var lines []string
						for _, i := range fn.Blocks[pc].Insts {
							lines, e = l.LiftInstructionToBuf(i, i.Address+uint64(i.Inst.Len), fn, lines)
							must(e)
						}
						lines = append(lines, l.EndBlock(y)...)
						row[mode] = strings.Join(lines, "\n") + "\n"
					}
					out = append(out, row)
				}
			}
		}
	}
	b, e := json.MarshalIndent(out, "", "  ")
	must(e)
	must(os.WriteFile(os.Args[2], b, 0644))
}
