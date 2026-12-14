package disasm

import "golang.org/x/arch/x86/x86asm"

// parityEffect extends the existing fixed-point solver without changing its
// CF/OF classification. Unknown instructions and calls keep parity observable.
// Undefined PF is conservatively preserved rather than used as a killer.
func parityEffect(inst x86asm.Inst) (reads, kills uint8) {
	return parityEffectWithCallKill(inst, false)
}

func parityEffectWithCallKill(inst x86asm.Inst, killCall bool) (reads, kills uint8) {
	switch inst.Op {
	case x86asm.CALL:
		if killCall {
			return 0, flagPF
		}
		return flagPF, 0
	case x86asm.JP, x86asm.JNP, x86asm.SETP, x86asm.SETNP,
		x86asm.CMOVP, x86asm.CMOVNP, x86asm.FCMOVU, x86asm.FCMOVNU,
		x86asm.LAHF, x86asm.PUSHF, x86asm.PUSHFD, x86asm.PUSHFQ:
		return flagPF, 0
	case x86asm.ADD, x86asm.ADC, x86asm.SUB, x86asm.SBB, x86asm.CMP,
		x86asm.TEST, x86asm.AND, x86asm.OR, x86asm.XOR, x86asm.NEG,
		x86asm.INC, x86asm.DEC, x86asm.XADD, x86asm.CMPXCHG,
		x86asm.SAHF, x86asm.POPF, x86asm.POPFD, x86asm.POPFQ,
		x86asm.COMISS, x86asm.UCOMISS, x86asm.COMISD, x86asm.UCOMISD,
		x86asm.VCOMISS, x86asm.VUCOMISS, x86asm.VCOMISD, x86asm.VUCOMISD,
		x86asm.FCOMI, x86asm.FCOMIP, x86asm.FUCOMI, x86asm.FUCOMIP:
		return 0, flagPF
	case x86asm.CMPSB, x86asm.CMPSW, x86asm.CMPSD, x86asm.CMPSQ,
		x86asm.SCASB, x86asm.SCASW, x86asm.SCASD, x86asm.SCASQ:
		if !hasRepPrefix(inst) {
			return 0, flagPF
		}
		return 0, 0
	case x86asm.SHL, x86asm.SHR, x86asm.SAR, x86asm.SHLD, x86asm.SHRD:
		// Counts at/above the operand width may have undefined flags.
		if c, ok := shiftImmCount(inst); ok && c > 0 && inst.DataSize > 0 && c < uint64(inst.DataSize) {
			return 0, flagPF
		}
		return 0, 0
	}
	if _, _, known := knownCarryOverflowEffect(inst); !known {
		return flagPF, 0
	}
	return 0, 0
}

// AnalyzeParityLiveness proves PF and AF dead using the shared solver while
// preserving all other annotations supplied by a caller that owns its CFG.
// The historical exported name is retained for existing replay callers.
func AnalyzeParityLiveness(fn *Function, isFunc func(uint64) bool) {
	if fn == nil {
		return
	}
	saved := make(map[uint64][]Instruction, len(fn.Blocks))
	for addr, b := range fn.Blocks {
		saved[addr] = append([]Instruction(nil), b.Insts...)
	}
	analyzeCarryOverflowLiveness(fn, isFunc)
	for addr, b := range fn.Blocks {
		for i := range b.Insts {
			pf := b.Insts[i].ParityDead
			af := b.Insts[i].AuxiliaryDead
			b.Insts[i] = saved[addr][i]
			b.Insts[i].ParityDead = pf
			b.Insts[i].AuxiliaryDead = af
		}
	}
}
