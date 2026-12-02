package lifter

// Host-owned GuestContext prefix from PS4Recomp 90b3df8. Never read FS:[0x70].
func (l *Arm64Lifter) hostContext(reg string) []string {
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
