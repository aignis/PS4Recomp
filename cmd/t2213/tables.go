// Saved dispatch metadata is reconstructed from the input assembly, not rediscovered.
package main

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
)

type savedTable struct {
	Function uint64   `json:"function"`
	Site     uint64   `json:"site"`
	Targets  []uint64 `json:"targets"`
}

// restoreJumpTables accepts only a complete emitted local dispatch region. Its
// constants, owner, indirect JMP and block destinations must agree. The input
// order is retained, including repeated destinations. No global entry is added.
func restoreJumpTables(raw []byte, functions map[uint64]*disasm.Function) ([]savedTable, error) {
	fnRE := regexp.MustCompile(`^_fn_0x([0-9a-f]+):$`)
	pcRE := regexp.MustCompile(`^    // 0x([0-9a-f]+): `)
	targetRE := regexp.MustCompile(`^cbz x16, L_fn_0x([0-9a-f]+)_loc_0x([0-9a-f]+)$`)
	immRE := regexp.MustCompile(`^mov(z|k) x16, #0x([0-9a-f]+)(?:, lsl #(0|16|32|48))?$`)
	var owner, site uint64
	var segment []string
	var rows []savedTable
	flush := func() error {
		text := strings.Join(segment, "\n")
		if !strings.Contains(text, "_outside_0x") && !strings.Contains(text, "_not_local_0x") && !strings.Contains(text, "cbz x16, L_fn_") {
			return nil
		}
		fn := functions[owner]
		if fn == nil {
			return fmt.Errorf("dispatch outside function")
		}
		suffix := fmt.Sprintf("L_fn_0x%x_", owner)
		outside := fmt.Sprintf("%soutside_0x%x", suffix, site)
		skip := fmt.Sprintf("%snot_local_0x%x", suffix, site)
		if strings.Count(text, outside+":") != 1 || strings.Count(text, skip+":") != 1 ||
			!strings.Contains(text, "b.lo "+outside) || !strings.Contains(text, "b.hs "+outside) ||
			!strings.Contains(text, "b "+skip) {
			return fmt.Errorf("incomplete dispatch %#x/%#x", owner, site)
		}
		var instruction *disasm.Instruction
		for _, block := range fn.Blocks {
			for i := range block.Insts {
				if block.Insts[i].Address == site {
					if i != len(block.Insts)-1 {
						return fmt.Errorf("nonterminal dispatch %#x", site)
					}
					instruction = &block.Insts[i]
				}
			}
		}
		if instruction == nil || instruction.Inst.Op != x86asm.JMP {
			return fmt.Errorf("dispatch is not JMP %#x", site)
		}
		switch instruction.Inst.Args[0].(type) {
		case x86asm.Reg, x86asm.Mem:
		default:
			return fmt.Errorf("direct dispatch %#x", site)
		}
		var targets []uint64
		var constant uint64
		have, compared := false, false
		for _, line := range segment {
			line = strings.TrimSpace(line)
			if m := immRE.FindStringSubmatch(line); m != nil {
				value, e := strconv.ParseUint(m[2], 16, 16)
				if e != nil {
					return e
				}
				shift, _ := strconv.ParseUint(m[3], 10, 8)
				if m[1] == "z" {
					constant = value << shift
					have = true
				} else {
					if !have {
						return fmt.Errorf("MOVK without MOVZ")
					}
					constant = (constant & ^(uint64(65535) << shift)) | (value << shift)
				}
				compared = false
			}
			if line == "eor x16, x16, x0" {
				if !have {
					return fmt.Errorf("missing target constant")
				}
				compared = true
			}
			if m := targetRE.FindStringSubmatch(line); m != nil {
				target := address(m[2])
				if address(m[1]) != owner || !have || !compared || constant != target || fn.Blocks[target] == nil || target < fn.EntryAddr || target >= fn.EndAddr {
					return fmt.Errorf("invalid target %#x at %#x/%#x", target, owner, site)
				}
				targets = append(targets, target)
				have = false
				compared = false
			} else if strings.HasPrefix(line, "cbz x16, L_fn_") {
				return fmt.Errorf("malformed target %q", line)
			}
		}
		if len(targets) == 0 {
			return fmt.Errorf("empty dispatch %#x", site)
		}
		if fn.JumpTables == nil {
			fn.JumpTables = map[uint64][]uint64{}
		}
		if _, ok := fn.JumpTables[site]; ok {
			return fmt.Errorf("duplicate dispatch %#x", site)
		}
		fn.JumpTables[site] = targets
		rows = append(rows, savedTable{owner, site, targets})
		return nil
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if m := fnRE.FindStringSubmatch(line); m != nil {
			if err := flush(); err != nil {
				return nil, err
			}
			segment = nil
			owner = address(m[1])
			site = 0
		} else if m := pcRE.FindStringSubmatch(line); m != nil {
			if err := flush(); err != nil {
				return nil, err
			}
			segment = nil
			site = address(m[1])
		} else {
			segment = append(segment, line)
		}
	}
	if err := flush(); err != nil {
		return nil, err
	}
	return rows, nil
}
