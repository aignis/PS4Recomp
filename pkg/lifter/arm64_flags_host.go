package lifter

// SetInlineHostCtx enables or disables inline Switch TLS host-context lookup (F2b.1).
func (l *Arm64Lifter) SetInlineHostCtx(on bool) {
	l.inlineHostCtx = on
}

// InlineHostCtx reports whether inline Switch TLS host-context lookup is enabled.
func (l *Arm64Lifter) InlineHostCtx() bool {
	return l != nil && l.inlineHostCtx
}

// SetYmmMaskScratch enables or disables per-function YMM mask scratch allocation (F2b.2).
func (l *Arm64Lifter) SetYmmMaskScratch(on bool) {
	l.ymmMaskScratch = on
}

// YmmMaskScratch reports whether per-function YMM mask scratch allocation is enabled.
func (l *Arm64Lifter) YmmMaskScratch() bool {
	return l != nil && l.ymmMaskScratch
}

// SetEflagsCallDead enables or disables EFLAGS dead-across-call lifter optimizations.
func (l *Arm64Lifter) SetEflagsCallDead(on bool) {
	l.eflagsCallDead = on
}

// SetSimdMovmsk enables or disables NEON bit-pack lowering for MOVMSKPS/VMOVMSKPS.
func (l *Arm64Lifter) SetSimdMovmsk(on bool) {
	l.simdMovmsk = on
}

// SimdMovmsk reports whether NEON bit-pack lowering for MOVMSKPS/VMOVMSKPS is enabled.
func (l *Arm64Lifter) SimdMovmsk() bool {
	return l != nil && l.simdMovmsk
}

// SetNoNoopMov enables or disables skipping redundant mov vD.16b, vD.16b in liftAvxScalarAlu.
func (l *Arm64Lifter) SetNoNoopMov(on bool) {
	l.noNoopMov = on
}

// NoNoopMov reports whether skipping redundant mov vD.16b, vD.16b is enabled.
func (l *Arm64Lifter) NoNoopMov() bool {
	return l != nil && l.noNoopMov
}

// SetMemOperandScratch enables or disables free-register scratch for memory operands in fixUpperHalves.
func (l *Arm64Lifter) SetMemOperandScratch(on bool) {
	l.memOperandScratch = on
}

// MemOperandScratch reports whether memOperandScratch is enabled.
func (l *Arm64Lifter) MemOperandScratch() bool {
	return l != nil && l.memOperandScratch
}

// Host-owned GuestContext prefix from PS4Recomp 90b3df8. Never read FS:[0x70].
func (l *Arm64Lifter) hostContext(reg string) []string {
	if l != nil && l.inlineHostCtx {
		l.hostCtxCounter++
		lbl := "L_hostctx_ok_" + uitoa(l.hostCtxCounter)
		return []string{
			"    mrs " + reg + ", tpidrro_el0",
			"    ldr " + reg + ", [" + reg + ", #504]",
			"    add " + reg + ", " + reg + ", #:tprel_hi12:lift_host_active_context_v2",
			"    add " + reg + ", " + reg + ", #:tprel_lo12_nc:lift_host_active_context_v2",
			"    ldr " + reg + ", [" + reg + "]",
			"    cbnz " + reg + ", " + lbl,
			"    mrs " + reg + ", tpidrro_el0",
			"    ldr " + reg + ", [" + reg + ", #504]",
			"    add " + reg + ", " + reg + ", #:tprel_hi12:lift_host_main_context_v2",
			"    add " + reg + ", " + reg + ", #:tprel_lo12_nc:lift_host_main_context_v2",
			lbl + ":",
		}
	}
	if reg == "x16" {
		return []string{"    str x30, [sp, #-16]!", "    bl _recomp_guest_context_v2", "    ldr x30, [sp], #16"}
	}
	return []string{"    stp x16, x30, [sp, #-16]!", "    bl _recomp_guest_context_v2", "    mov " + reg + ", x16", "    ldp x16, x30, [sp], #16"}
}

// x4/x5/x6 are scratch; callers retain original operand XOR in w5 for AF.
// No instruction here changes NZCV; V remains OF, including across block joins.
func (l *Arm64Lifter) parityAux(result string, auxiliary bool) []string {
	auxiliary = auxiliary && !l.auxiliaryDead
	if l.parityDead && !auxiliary {
		return nil
	}
	r := "w" + result[1:]
	code := []string{"    eor w4, " + r + ", " + r + ", lsr #4",
		"    eor w4, w4, w4, lsr #2", "    eor w4, w4, w4, lsr #1",
		"    eor w4, w4, #1", "    and w4, w4, #1"}
	if l.parityDead {
		code = nil
	}
	if auxiliary {
		code = append(code, "    eor w5, w5, "+r, "    ubfx w5, w5, #4, #1")
	}
	code = append(code, l.hostContext("x6")...)
	if !l.parityDead {
		code = append(code, "    strb w4, [x6, #0x9c]")
	}
	if auxiliary {
		code = append(code, "    strb w5, [x6, #0x9d]")
	}
	return code
}

func (l *Arm64Lifter) clearParityAux() []string {
	if l.parityDead && l.auxiliaryDead {
		return nil
	}
	code := l.hostContext("x6")
	if !l.parityDead {
		code = append(code, "    strb wzr, [x6, #0x9c]")
	}
	if !l.auxiliaryDead {
		code = append(code, "    strb wzr, [x6, #0x9d]")
	}
	return code
}

// Parity branch tokens do not consume or overwrite canonical NZCV.
func armFlagBranch(cond, target string) string {
	if cond == "pf" {
		return "    cbnz w0, " + target
	}
	if cond == "npf" {
		return "    cbz w0, " + target
	}
	return "    b." + cond + " " + target
}
