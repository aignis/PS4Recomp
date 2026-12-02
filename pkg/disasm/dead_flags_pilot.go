package disasm

import (
	"fmt"
	"golang.org/x/arch/x86/x86asm"
)

// pilotPairs is an inventory, not a global liveness policy. No other function
// or address is enabled. Normal compilation never calls this opt-in pass.
var pilotPairs = map[uint64]uint64{0x7ccdd: 0x7ccdf, 0x7d039: 0x7d03c, 0x7d411: 0x7d413, 0x7d4c4: 0x7d4c6, 0x7d6e9: 0x7d6eb, 0x7d7a0: 0x7d7a2, 0x7dccc: 0x7dccf, 0x7de74: 0x7de77, 0x7e1fe: 0x7e201, 0x7ea8f: 0x7ea92, 0x7f1f3: 0x7f1f6, 0x7fc82: 0x7fc85, 0x80b5b: 0x80b5d, 0x812f2: 0x812f5}

func pilotReg(a x86asm.Arg) bool {
	r, ok := a.(x86asm.Reg)
	return ok && (r >= x86asm.EAX && r <= x86asm.R15L || r >= x86asm.RAX && r <= x86asm.R15)
}
func pilotPlain(i x86asm.Inst) bool {
	if i.Mode != 64 || i.MemBytes != 0 || i.PCRel != 0 || i.Broadcast || i.Zeroing || i.SAE || i.Rounding != 0 {
		return false
	}
	// A single effective REX encoding is required for many 64-bit GPRs; it
	// carries register/width information, not a guest observation or REP/LOCK.
	rex := 0
	for _, p := range i.Prefix {
		if p == 0 {
			continue
		}
		b := byte(p)
		if b < 0x40 || b > 0x4f {
			return false
		}
		rex++
		if rex > 1 {
			return false
		}
	}
	return true
}

// pilotAdjacent rejects every intervening instruction, including flag readers,
// memory faults, callbacks, unknown operations, and cross-block overwrites.
func pilotAdjacent(a, b Instruction) bool {
	if a.SkipFlags || a.CarryDead || a.OverflowDead || b.SkipFlags || b.CarryDead || b.OverflowDead {
		return false
	}
	if a.Address+uint64(a.Inst.Len) != b.Address || a.Inst.Len <= 0 || b.Inst.Len <= 0 || !pilotPlain(a.Inst) || !pilotPlain(b.Inst) {
		return false
	}
	if a.Inst.Op != x86asm.INC && a.Inst.Op != x86asm.DEC {
		return false
	}
	if !pilotReg(a.Inst.Args[0]) || a.Inst.Args[1] != nil {
		return false
	}
	switch b.Inst.Op {
	case x86asm.ADD, x86asm.SUB, x86asm.CMP, x86asm.TEST, x86asm.AND, x86asm.OR, x86asm.XOR:
	default:
		return false
	}
	if !pilotReg(b.Inst.Args[0]) || b.Inst.Args[2] != nil {
		return false
	}
	switch b.Inst.Args[1].(type) {
	case x86asm.Reg:
		if !pilotReg(b.Inst.Args[1]) {
			return false
		}
	case x86asm.Imm:
	default:
		return false
	}
	return true
}

// ApplyDeadFlagsPilot validates the entire inventory before changing anything.
// Observation at intermediate guest PCs (e.g. precise asynchronous exceptions)
// is outside this pilot's contract; no callbacks or instrumentation may be
// inserted between these adjacent register operations in final assembly.
func ApplyDeadFlagsPilot(fn *Function) error {
	if fn.EntryAddr != 0x7b330 || fn.EndAddr != 0x8132a {
		return fmt.Errorf("pilot function extent mismatch")
	}
	selected := map[uint64]*Instruction{}
	for _, block := range fn.Blocks {
		for j := 0; j+1 < len(block.Insts); j++ {
			a, b := &block.Insts[j], block.Insts[j+1]
			want, ok := pilotPairs[a.Address]
			if !ok {
				continue
			}
			if b.Address != want || fn.Blocks[b.Address] != nil || !pilotAdjacent(*a, b) {
				return fmt.Errorf("pilot pair rejected at %#x", a.Address)
			}
			if selected[a.Address] != nil {
				return fmt.Errorf("duplicate pilot site %#x", a.Address)
			}
			selected[a.Address] = a
		}
	}
	if len(selected) != len(pilotPairs) {
		return fmt.Errorf("pilot inventory: %d != %d", len(selected), len(pilotPairs))
	}
	for _, a := range selected {
		a.SkipFlags = true
	}
	return nil
}
