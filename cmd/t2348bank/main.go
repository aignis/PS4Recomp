// Memory policy differential fixtures; no corpus input and no lowering changes.
package main

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/arch/x86/x86asm"
	"os"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/lifter"
	"sort"
	"strings"
)

func main() {
	var rows []map[string]interface{}
	ordinary := []string{"8a07", "668b07", "8b07", "488b07", "8807", "668907", "8907", "488907", "0107", "480107"}
	atomic := []string{"f00107", "f00fc107", "f00fb10f", "8707", "f0ff07", "f00907", "f00fab07", "f0482907", "f02007", "66f03107", "f048ff4f08", "f0830710", "f0f717", "f0f71f", "f01107", "f01827", "f0480fba3705", "66f00fbb07", "f00fc027", "f00fb017", "488737", "f0480fc70f", "f00fc70f"}
	for group, forms := range map[string][]string{"ordinary": ordinary, "atomic": atomic, "fence": {"0faef0", "0faee8", "0faef8"}} {
		for _, code := range forms {
			offsets := []int{0}
			if group == "ordinary" {
				offsets = []int{0, 1, 15, 63, 4095}
			}
			if group == "atomic" && code != "f0480fc70f" {
				offsets = []int{0, 8}
			}
			for _, off := range offsets {
				raw, err := hex.DecodeString(code + "9c5a")
				if err != nil {
					panic(err)
				}
				row := map[string]interface{}{"name": fmt.Sprintf("%s-%s-%d", group, code, off), "hex": hex.EncodeToString(raw), "offset": off, "group": group}
				for _, mode := range []string{"off", "on"} {
					l := lifter.NewArm64Lifter(nil)
					l.SetTSO(mode == "on")
					fn := &disasm.Function{EntryAddr: 0x1000, Blocks: map[uint64]*disasm.BasicBlock{}}
					var lines []string
					for pos := 0; pos < len(raw); {
						inst, e := x86asm.Decode(raw[pos:], 64)
						if e != nil {
							panic(e)
						}
						pc := uint64(0x1000 + pos)
						lines, e = l.LiftInstructionToBuf(disasm.Instruction{Address: pc, Inst: inst}, pc+uint64(inst.Len), fn, lines)
						if e != nil {
							panic(e)
						}
						pos += inst.Len
					}
					row[mode] = strings.Join(lines, "\n") + "\n"
				}
				if group != "ordinary" && row["on"] != row["off"] {
					panic("atomic/fence changed with TSO: " + row["name"].(string))
				}
				rows = append(rows, row)
			}
		}
	}
	// Stable order is part of the reproducible bank.
	sort.Slice(rows, func(i, j int) bool { return rows[i]["name"].(string) < rows[j]["name"].(string) })
	b, e := json.MarshalIndent(rows, "", "  ")
	if e != nil {
		panic(e)
	}
	if e = os.WriteFile(os.Args[1], b, 0644); e != nil {
		panic(e)
	}
}
