package emitter

import (
	"fmt"
	"strconv"
	"strings"
)

const (
	maxCoalesceStackOffset = 496
	maxCoalesceStackStreak = (maxCoalesceStackOffset / 8) + 1 // 63 => max offset 8*(63-1)=496
)

// SetCoalesceX26Stack enables or disables intrablock coalescing of x26 guest-stack PUSH/POP streaks.
func (e *AsmEmitter) SetCoalesceX26Stack(on bool) {
	e.coalesceX26Stack = on
}

// coalesceX26StackBlock groups consecutive intrablock guest-stack PUSH and POP
// sequences using x26 into a single x26 adjustment, x16 base calculation, and stp/ldp pairs.
func coalesceX26StackBlock(lines []string) []string {
	if len(lines) < 4 {
		return lines
	}
	out := make([]string, len(lines))
	copy(out, lines)

	for i := 0; i < len(out); i++ {
		s0 := strings.TrimSpace(out[i])
		if isNonCodeOrBoundary(s0) {
			continue
		}

		isPush := false
		reg, lastEnd, ok := matchPushPair(out, i)
		if ok {
			isPush = true
		} else {
			reg, lastEnd, ok = matchPopPair(out, i)
		}
		if !ok {
			continue
		}

		regs := []string{reg}
		for len(regs) < maxCoalesceStackStreak {
			next := nextCodeIndexInBlock(out, lastEnd+1)
			if next < 0 {
				break
			}
			var nextReg string
			var nextEnd int
			var matched bool
			if isPush {
				nextReg, nextEnd, matched = matchPushPair(out, next)
			} else {
				nextReg, nextEnd, matched = matchPopPair(out, next)
			}
			if !matched {
				break
			}
			regs = append(regs, nextReg)
			lastEnd = nextEnd
		}

		if len(regs) < 2 {
			i = lastEnd
			continue
		}
		if !x16DiesAfter(out, lastEnd+1) {
			i = lastEnd
			continue
		}

		insns := buildCoalescedStackInsns(regs, isPush)
		if len(insns) >= 2*len(regs) {
			i = lastEnd
			continue
		}

		var replacement []string
		for k := i; k <= lastEnd; k++ {
			trimmed := strings.TrimSpace(out[k])
			if strings.HasPrefix(trimmed, "//") || strings.HasPrefix(trimmed, ".") {
				replacement = append(replacement, out[k])
			}
		}
		replacement = append(replacement, insns...)

		tail := append([]string(nil), out[lastEnd+1:]...)
		out = append(out[:i], replacement...)
		out = append(out, tail...)
		i += len(replacement) - 1
	}

	return out
}

func buildCoalescedStackInsns(regs []string, isPush bool) []string {
	n := len(regs)
	totalBytes := 8 * n
	insns := make([]string, 0, 2+n)

	if isPush {
		insns = append(insns,
			"    sub x26, x26, #"+strconv.Itoa(totalBytes),
			"    add x16, x28, x26",
		)
		for k := 0; k < n; {
			r0 := regs[n-1-k]
			off := 8 * k
			if k+1 < n {
				r1 := regs[n-2-k]
				insns = append(insns, fmt.Sprintf("    stp %s, %s, [x16, #%d]", r0, r1, off))
				k += 2
			} else {
				insns = append(insns, fmt.Sprintf("    str %s, [x16, #%d]", r0, off))
				k++
			}
		}
		return insns
	}

	insns = append(insns,
		"    add x16, x28, x26",
		"    add x26, x26, #"+strconv.Itoa(totalBytes),
	)
	for k := 0; k < n; {
		off := 8 * k
		if k+1 < n && regs[k] != regs[k+1] {
			insns = append(insns, fmt.Sprintf("    ldp %s, %s, [x16, #%d]", regs[k], regs[k+1], off))
			k += 2
		} else {
			insns = append(insns, fmt.Sprintf("    ldr %s, [x16, #%d]", regs[k], off))
			k++
		}
	}
	return insns
}

func matchPushPair(lines []string, start int) (reg string, endIdx int, ok bool) {
	if strings.TrimSpace(lines[start]) != "sub x26, x26, #8" {
		return "", -1, false
	}
	j := nextCodeIndexInBlock(lines, start+1)
	if j < 0 {
		return "", -1, false
	}
	r, ok := parseStackMemOp(strings.TrimSpace(lines[j]), "str", true)
	if !ok {
		return "", -1, false
	}
	return r, j, true
}

func matchPopPair(lines []string, start int) (reg string, endIdx int, ok bool) {
	r, ok := parseStackMemOp(strings.TrimSpace(lines[start]), "ldr", false)
	if !ok {
		return "", -1, false
	}
	j := nextCodeIndexInBlock(lines, start+1)
	if j < 0 {
		return "", -1, false
	}
	if strings.TrimSpace(lines[j]) != "add x26, x26, #8" {
		return "", -1, false
	}
	return r, j, true
}

func parseStackMemOp(s, op string, allowXZR bool) (string, bool) {
	prefix := op + " "
	const suffix = ", [x28, x26]"
	if !strings.HasPrefix(s, prefix) || !strings.HasSuffix(s, suffix) {
		return "", false
	}
	reg := strings.TrimSpace(strings.TrimSuffix(strings.TrimPrefix(s, prefix), suffix))
	if !isAllowedStackReg(reg, allowXZR) {
		return "", false
	}
	return reg, true
}

func isAllowedStackReg(reg string, allowXZR bool) bool {
	switch reg {
	case "x26", "x28", "x16", "sp":
		return false
	case "xzr":
		return allowXZR
	}
	return isGPR0To30(reg)
}
