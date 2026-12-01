package lifter

import (
	"fmt"
	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
	"strings"
)

// ConfigureSoftFlags enables the separately versioned CPU delta. All translated
// participants must agree; the safe bridge and context-v2 layout are unchanged.
func (l *Arm64Lifter) ConfigureSoftFlags(enabled bool) error {
	if l.currentFn != nil {
		return fmt.Errorf("soft flags configuration after translation")
	}
	if enabled && !l.safeDispatch {
		return fmt.Errorf("soft flags require safe dispatch")
	}
	l.softFlags = enabled
	return nil
}

func (l *Arm64Lifter) SoftFlagsEnabled() bool { return l.softFlags }

// softArith computes the defined low-byte PF and, for arithmetic, AF from the
// original operands and mathematical result, before the hardware lowering can
// overwrite an aliased input. No instructions here modify NZCV or guest memory.
// Logical AF is architecturally undefined and is left untouched.
func (l *Arm64Lifter) softArith(a, b, op string, af, carry bool) []string {
	w := func(r string) string {
		if strings.HasPrefix(r, "x") {
			return "w" + r[1:]
		}
		return r
	}
	out := []string{fmt.Sprintf("    mov w5, %s", w(a)), fmt.Sprintf("    mov w6, %s", w(b))}
	if carry {
		out = append(out, fmt.Sprintf("    cset w7, %s", l.carryCond(true)))
	}
	out = append(out, fmt.Sprintf("    %s w4, w5, w6", op))
	if carry {
		out = append(out, fmt.Sprintf("    %s w4, w4, w7", op))
	}
	if af {
		out = append(out, "    eor w5, w5, w6", "    eor w5, w5, w4", "    ubfx w5, w5, #4, #1")
	}
	out = append(out, "    eor w4, w4, w4, lsr #4", "    eor w4, w4, w4, lsr #2", "    eor w4, w4, w4, lsr #1", "    and w4, w4, #1", "    eor w4, w4, #1")
	out = append(out, l.emitLoadCtxPtr("x7")...)
	out = append(out, "    strb w4, [x7, #0x9c]")
	if af {
		out = append(out, "    strb w5, [x7, #0x9d]")
	}
	return out
}

// softParity updates only the architecturally defined parity result. Count-zero
// branches must bypass it; rotations must never call it. Scratch: x5 and x7.
func (l *Arm64Lifter) softParity(result string) []string {
	w := result
	if strings.HasPrefix(w, "x") {
		w = "w" + w[1:]
	}
	out := []string{"    mov w5, " + w, "    eor w5, w5, w5, lsr #4", "    eor w5, w5, w5, lsr #2", "    eor w5, w5, w5, lsr #1", "    and w5, w5, #1", "    eor w5, w5, #1"}
	out = append(out, l.emitLoadCtxPtr("x7")...)
	return append(out, "    strb w5, [x7, #0x9c]")
}
func (l *Arm64Lifter) clearSoftArithmetic() []string {
	out := l.emitLoadCtxPtr("x7")
	return append(out, "    strb wzr, [x7, #0x9c]", "    strb wzr, [x7, #0x9d]")
}
func (l *Arm64Lifter) softRead(ctx, r string) []string {
	out := l.emitLoadCtxPtr(ctx)
	return append(out, "    ldrb w5, ["+ctx+", #0x9c]", "    orr "+r+", "+r+", w5, lsl #2", "    ldrb w5, ["+ctx+", #0x9d]", "    orr "+r+", "+r+", w5, lsl #4")
}
func (l *Arm64Lifter) softWrite(ctx, r string) []string {
	out := l.emitLoadCtxPtr(ctx)
	return append(out, "    ubfx w5, "+r+", #2, #1", "    strb w5, ["+ctx+", #0x9c]", "    ubfx w5, "+r+", #4, #1", "    strb w5, ["+ctx+", #0x9d]")
}
func (l *Arm64Lifter) liftParity(inst disasm.Instruction, nextPC uint64, fn *disasm.Function, lines []string, positive bool) ([]string, error) {
	l.currentFn = fn
	l.currentSite = inst.Address
	lines = append(lines, l.emitLoadCtxPtr("x7")...)
	lines = append(lines, "    ldrb w7, [x7, #0x9c]")
	name := inst.Inst.Op.String()
	if strings.HasPrefix(name, "J") {
		lines = append(lines, l.normalizeCarry()...)
		rel, ok := inst.Inst.Args[0].(x86asm.Rel)
		if !ok {
			return nil, fmt.Errorf("invalid parity branch")
		}
		label := fmt.Sprintf("L_soft_pf_%x_%d", inst.Address, l.labelCounter)
		l.labelCounter++
		branch := "cbz"
		if !positive {
			branch = "cbnz"
		}
		lines = append(lines, "    "+branch+" w7, "+label)
		lines = append(lines, l.branchTo(fn, uint64(int64(nextPC)+int64(rel)))...)
		return append(lines, label+":"), nil
	}
	// Use a temporary NZCV for existing memory/register SET/CMOV lowerers, then
	// restore the complete live integer flags, including OF. No branch loses it.
	lines = append(lines, "    mrs x6, nzcv", "    cmp w7, #0")
	cond := "ne"
	if !positive {
		cond = "eq"
	}
	var err error
	if strings.HasPrefix(name, "SET") {
		lines, err = l.liftSetcc(inst, nextPC, cond, lines)
	} else {
		lines, err = l.liftCmovcc(inst, nextPC, cond, lines)
	}
	return append(lines, "    msr nzcv, x6"), err
}

// A deliberately closed admission list: an unmodeled producer must fail
// translation, rather than silently retain an earlier PF/AF. Expanding this
// list requires instruction semantics and differential execution evidence.
func checkSoftFlags(i x86asm.Inst) error {
	if HasLockPrefix(i) {
		return fmt.Errorf("soft flags: uncertified LOCK producer %s", i.Op)
	}
	if _, ok := x86CondIndex(i.Op); ok {
		return nil
	}
	switch i.Op {
	case x86asm.MOVDQA, x86asm.MOVDQU, x86asm.VMOVDQA, x86asm.VMOVDQU,
		x86asm.SHL, x86asm.SHR, x86asm.SAR, x86asm.ROL, x86asm.ROR, x86asm.RCL, x86asm.RCR,
		x86asm.PTEST, x86asm.VPTEST, x86asm.POPCNT, x86asm.TZCNT, x86asm.LZCNT,
		x86asm.ADD, x86asm.SUB, x86asm.CMP, x86asm.ADC, x86asm.SBB, x86asm.INC, x86asm.DEC, x86asm.NEG,
		x86asm.AND, x86asm.OR, x86asm.XOR, x86asm.TEST, x86asm.LAHF, x86asm.SAHF, x86asm.PUSHFQ, x86asm.POPFQ,
		x86asm.CLC, x86asm.STC, x86asm.CMC, x86asm.CLD, x86asm.STD,
		x86asm.UCOMISS, x86asm.COMISS, x86asm.UCOMISD, x86asm.COMISD, x86asm.VUCOMISS, x86asm.VCOMISS, x86asm.VUCOMISD, x86asm.VCOMISD,
		x86asm.MOV, x86asm.MOVZX, x86asm.MOVSX, x86asm.MOVSXD, x86asm.LEA, x86asm.NOP, x86asm.NOT,
		x86asm.PUSH, x86asm.POP, x86asm.CALL, x86asm.JMP, x86asm.RET, x86asm.LEAVE, x86asm.XCHG:
		return nil
	}
	return fmt.Errorf("soft flags: uncertified instruction %s", i.Op)
}
