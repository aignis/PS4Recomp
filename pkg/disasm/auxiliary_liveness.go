package disasm

import "golang.org/x/arch/x86/x86asm"

// Only defined AF writes kill the previous value. Undefined flags and
// instructions without an explicit contract remain conservative.
func auxiliaryEffect(inst x86asm.Inst) (reads, kills uint8) {
	return auxiliaryEffectWithCallKill(inst, false)
}

func auxiliaryEffectWithCallKill(inst x86asm.Inst, killCall bool) (reads, kills uint8) {
	switch inst.Op {
	case x86asm.CALL:
		if killCall {
			return 0, flagAF
		}
		return flagAF, 0
	case x86asm.LAHF, x86asm.PUSHF, x86asm.PUSHFD, x86asm.PUSHFQ,
		x86asm.AAA, x86asm.AAS, x86asm.DAA, x86asm.DAS:
		return flagAF, 0
	case x86asm.ADD, x86asm.ADC, x86asm.SUB, x86asm.SBB, x86asm.CMP,
		x86asm.INC, x86asm.DEC, x86asm.NEG, x86asm.XADD, x86asm.CMPXCHG,
		x86asm.SAHF, x86asm.POPF, x86asm.POPFD, x86asm.POPFQ,
		x86asm.COMISS, x86asm.UCOMISS, x86asm.COMISD, x86asm.UCOMISD,
		x86asm.VCOMISS, x86asm.VUCOMISS, x86asm.VCOMISD, x86asm.VUCOMISD,
		x86asm.FCOMI, x86asm.FCOMIP, x86asm.FUCOMI, x86asm.FUCOMIP:
		return 0, flagAF
	case x86asm.CMPSB, x86asm.CMPSW, x86asm.CMPSD, x86asm.CMPSQ,
		x86asm.SCASB, x86asm.SCASW, x86asm.SCASD, x86asm.SCASQ:
		if !hasRepPrefix(inst) {
			return 0, flagAF
		}
		return 0, 0
	}
	if _, _, known := knownCarryOverflowEffect(inst); !known {
		return flagAF, 0
	}
	return 0, 0
}
