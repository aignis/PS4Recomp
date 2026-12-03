package disasm

import "golang.org/x/arch/x86/x86asm"

// DirectCallContract must cover the guest return-address store and any entry
// instrumentation before the callee. False is the production/default policy.
type DirectCallContract struct{ EntryFaultsAndObserversExcluded bool }
type DirectCallReport struct{ DirectCalls, OverwritesPF, OverwritesAF, AppliedPF, AppliedAF int }

// AnalyzeDirectCallFlags is an opt-in pilot; no decoder/replay path enables it.
// A summary proves an incoming flag overwritten before reads, unknown effects,
// memory/exception points or unproved control flow. Cycles fail conservatively.
func AnalyzeDirectCallFlags(functions map[uint64]*Function, c DirectCallContract) DirectCallReport {
	var prove func(*Function, uint64, int, uint8, map[[3]uint64]bool) bool
	prove = func(fn *Function, pc uint64, index int, flag uint8, seen map[[3]uint64]bool) bool {
		if fn == nil {
			return false
		}
		b := fn.Blocks[pc]
		if b == nil || index >= len(b.Insts) {
			return false
		}
		key := [3]uint64{fn.EntryAddr, pc, uint64(index)}
		if seen[key] {
			return false
		}
		seen[key] = true
		defer delete(seen, key)
		in := b.Insts[index]
		op := in.Inst.Op
		for _, prefix := range in.Inst.Prefix {
			if prefix == 0 {
				break
			}
			b := byte(prefix)
			if b != 0x66 && (b < 0x40 || b > 0x4f) {
				return false
			}
		}
		for _, arg := range in.Inst.Args {
			if r, ok := arg.(x86asm.Reg); ok && (r < x86asm.AL || r > x86asm.R15) {
				return false
			}
		}

		if op == x86asm.CALL {
			rel, ok := in.Inst.Args[0].(x86asm.Rel)
			if !ok || !c.EntryFaultsAndObserversExcluded {
				return false
			}
			target := uint64(int64(in.Address+uint64(in.Inst.Len)) + int64(rel))
			return prove(functions[target], target, 0, flag, seen)
		}
		for _, arg := range in.Inst.Args {
			if _, ok := arg.(x86asm.Mem); ok {
				return false
			}
		}
		// Only explicitly classified, nonfaulting integer register operations and
		// local control transfers may precede the killing write. No broad SIMD/x87
		// neutral classification or stack/privileged/exception operation is trusted.
		switch op {
		case x86asm.ADD, x86asm.ADC, x86asm.SUB, x86asm.SBB, x86asm.CMP, x86asm.INC, x86asm.DEC, x86asm.NEG,
			x86asm.TEST, x86asm.AND, x86asm.OR, x86asm.XOR, x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD,
			x86asm.NOP, x86asm.JMP, x86asm.RET:
		default:
			if !isJcc(op) {
				return false
			}
		}
		r, k := parityEffect(in.Inst)
		if flag == flagAF {
			r, k = auxiliaryEffect(in.Inst)
		}
		if r&flag != 0 {
			return false
		}
		if k&flag != 0 {
			return true
		}
		if index+1 < len(b.Insts) {
			return prove(fn, pc, index+1, flag, seen)
		}
		succ, unknown := blockSuccessors(fn, b, nil)
		if unknown {
			// Resolve only direct tail thunks whose complete destination is available.
			if op != x86asm.JMP {
				return false
			}
			rel, ok := in.Inst.Args[0].(x86asm.Rel)
			if !ok {
				return false
			}
			target := uint64(int64(in.Address+uint64(in.Inst.Len)) + int64(rel))
			if fn.Blocks[target] != nil {
				return false
			}
			return prove(functions[target], target, 0, flag, seen)
		}
		if len(succ) == 0 {
			return false
		}
		for _, s := range succ {
			if !prove(fn, s, 0, flag, seen) {
				return false
			}
		}
		return true
	}
	var report DirectCallReport
	for _, fn := range functions {
		if fn == nil {
			continue
		}
		for _, b := range fn.Blocks {
			for i := range b.Insts {
				in := &b.Insts[i]
				in.callKills = 0
				if in.Inst.Op != x86asm.CALL {
					continue
				}
				rel, ok := in.Inst.Args[0].(x86asm.Rel)
				if !ok {
					continue
				}
				report.DirectCalls++
				target := uint64(int64(in.Address+uint64(in.Inst.Len)) + int64(rel))
				for _, flag := range []uint8{flagPF, flagAF} {
					if prove(functions[target], target, 0, flag, map[[3]uint64]bool{}) {
						if flag == flagPF {
							report.OverwritesPF++
						} else {
							report.OverwritesAF++
						}
						if c.EntryFaultsAndObserversExcluded {
							in.callKills |= flag
							if flag == flagPF {
								report.AppliedPF++
							} else {
								report.AppliedAF++
							}
						}
					}
				}
			}
		}
	}
	for _, fn := range functions {
		AnalyzeParityLiveness(fn, func(pc uint64) bool { return functions[pc] != nil })
	}
	return report
}
