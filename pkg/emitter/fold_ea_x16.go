package emitter

import (
	"strconv"
	"strings"
)

// SetFoldEaX16 enables or disables intrablock folding of x16 effective-address patterns.
func (e *AsmEmitter) SetFoldEaX16(on bool) {
	e.foldEaX16 = on
}

// foldEaX16Block applies local intrablock folding for x16 effective-address patterns:
// 1) mov x16, xR + add/sub x16, x16, #imm -> add/sub x16, xR, #imm
// 2) add/sub x16, xR, #imm + mov xD, x16 (when x16 dies) -> add/sub xD, xR, #imm
// 3) mov x16, xR + simple load/store [x28, x16] (when x16 dies) -> [x28, xR]
func foldEaX16Block(lines []string) []string {
	if len(lines) < 2 {
		return lines
	}
	out := make([]string, len(lines))
	copy(out, lines)

	for {
		changed := false
		for i := 0; i < len(out); i++ {
			s0 := strings.TrimSpace(out[i])
			if isNonCodeOrBoundary(s0) {
				continue
			}
			j := nextCodeIndexInBlock(out, i+1)
			if j < 0 {
				continue
			}
			s1 := strings.TrimSpace(out[j])

			// Pattern 1: mov x16, xR + add/sub x16, x16, #imm -> add/sub x16, xR, #imm
			if xR, ok := parseMovToX16(s0); ok {
				if op, imm, ok := parseAddSubX16SelfImm(s1); ok {
					out[j] = "    " + op + " x16, " + xR + ", " + imm
					out = append(out[:i], out[i+1:]...)
					changed = true
					break
				}
			}

			// Pattern 2: add/sub x16, xR, #imm + mov xD, x16 (x16 dies) -> add/sub xD, xR, #imm
			if op, xR, imm, ok := parseAddSubX16FromGPRImm(s0); ok {
				if xD, ok := parseMovFromX16(s1); ok && x16DiesAfter(out, j+1) {
					out[j] = "    " + op + " " + xD + ", " + xR + ", " + imm
					out = append(out[:i], out[i+1:]...)
					changed = true
					break
				}
			}

			// Pattern 3: mov x16, xR + simple load/store [x28, x16] (x16 dies) -> [x28, xR]
			if xR, ok := parseMovToX16(s0); ok {
				if folded, ok := foldSimpleMemX16(s1, xR); ok && x16DiesAfter(out, j+1) {
					out[j] = "    " + folded
					out = append(out[:i], out[i+1:]...)
					changed = true
					break
				}
			}
		}
		if !changed {
			break
		}
	}
	return out
}

func isNonCodeOrBoundary(s string) bool {
	return s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ":")
}

func nextCodeIndexInBlock(lines []string, start int) int {
	for i := start; i < len(lines); i++ {
		s := strings.TrimSpace(lines[i])
		if s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, ".") {
			continue
		}
		if strings.HasSuffix(s, ":") {
			return -1
		}
		return i
	}
	return -1
}

func isGPR0To30(reg string) bool {
	if len(reg) < 2 || reg[0] != 'x' {
		return false
	}
	n, err := strconv.Atoi(reg[1:])
	return err == nil && n >= 0 && n <= 30
}

func parseMovToX16(s string) (string, bool) {
	if !strings.HasPrefix(s, "mov ") {
		return "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(s, "mov "))
	if !strings.HasPrefix(rest, "x16,") {
		return "", false
	}
	src := strings.TrimSpace(strings.TrimPrefix(rest, "x16,"))
	if !isGPR0To30(src) {
		return "", false
	}
	return src, true
}

func parseMovFromX16(s string) (string, bool) {
	if !strings.HasPrefix(s, "mov ") {
		return "", false
	}
	rest := strings.TrimSpace(strings.TrimPrefix(s, "mov "))
	parts := strings.SplitN(rest, ",", 2)
	if len(parts) != 2 {
		return "", false
	}
	dst := strings.TrimSpace(parts[0])
	src := strings.TrimSpace(parts[1])
	if src != "x16" || !isGPR0To30(dst) {
		return "", false
	}
	return dst, true
}

func parseAddSubX16SelfImm(s string) (op, imm string, ok bool) {
	op, xR, imm, ok := parseAddSubX16FromGPRImm(s)
	if !ok || xR != "x16" {
		return "", "", false
	}
	return op, imm, true
}

func parseAddSubX16FromGPRImm(s string) (op, xR, imm string, ok bool) {
	switch {
	case strings.HasPrefix(s, "add "):
		op = "add"
	case strings.HasPrefix(s, "sub "):
		op = "sub"
	default:
		return "", "", "", false
	}
	rest := strings.TrimSpace(s[4:])
	parts := strings.SplitN(rest, ",", 3)
	if len(parts) != 3 {
		return "", "", "", false
	}
	dst := strings.TrimSpace(parts[0])
	src := strings.TrimSpace(parts[1])
	imm = strings.TrimSpace(parts[2])
	if dst != "x16" || !isGPR0To30(src) || !strings.HasPrefix(imm, "#") || mentionsX16(imm) {
		return "", "", "", false
	}
	return op, src, imm, true
}

func foldSimpleMemX16(s, xR string) (string, bool) {
	if !strings.HasSuffix(s, ", [x28, x16]") {
		return "", false
	}
	spIdx := strings.IndexByte(s, ' ')
	if spIdx <= 0 {
		return "", false
	}
	op := s[:spIdx]
	isStore := false
	switch op {
	case "ldr", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw":
	case "str", "strb", "strh":
		isStore = true
	default:
		return "", false
	}
	rest := strings.TrimSpace(s[spIdx+1:])
	rt := strings.TrimSpace(strings.TrimSuffix(rest, ", [x28, x16]"))
	if rt == "" || strings.Contains(rt, ",") || strings.Contains(rt, "[") {
		return "", false
	}
	if isStore && (rt == "x16" || rt == "w16") {
		return "", false
	}
	return op + " " + rt + ", [x28, " + xR + "]", true
}

func x16DiesAfter(lines []string, start int) bool {
	for i := start; i < len(lines); i++ {
		s := strings.TrimSpace(lines[i])
		if s == "" || strings.HasPrefix(s, "//") || strings.HasPrefix(s, ".") {
			continue
		}
		if strings.HasSuffix(s, ":") || isControlFlow(s) {
			return false
		}
		if isPureWriteX16(s) {
			return true
		}
		if mentionsX16(s) {
			return false
		}
	}
	return false
}

func isControlFlow(s string) bool {
	spIdx := strings.IndexByte(s, ' ')
	mnem := s
	if spIdx >= 0 {
		mnem = s[:spIdx]
	}
	if strings.HasPrefix(mnem, "b.") {
		return true
	}
	switch mnem {
	case "b", "bl", "br", "blr", "ret", "cbz", "cbnz", "tbz", "tbnz":
		return true
	}
	return false
}

func isPureWriteX16(s string) bool {
	spIdx := strings.IndexByte(s, ' ')
	if spIdx <= 0 {
		return false
	}
	mnem := s[:spIdx]
	switch mnem {
	case "mov", "movz", "movn",
		"add", "adds", "sub", "subs",
		"ldr", "ldur", "ldrb", "ldrh", "ldrsb", "ldrsh", "ldrsw", "ldar", "ldarb", "ldarh",
		"sxtw", "uxtw", "sxth", "sxtb", "uxth", "uxtb",
		"cset", "csetm", "csel",
		"adrp", "adr",
		"and", "ands", "orr", "eor", "lsl", "lsr", "asr", "mul", "udiv", "sdiv":
	default:
		return false
	}
	rest := strings.TrimSpace(s[spIdx+1:])
	comma := strings.IndexByte(rest, ',')
	if comma <= 0 {
		return false
	}
	dst := strings.TrimSpace(rest[:comma])
	if dst != "x16" && dst != "w16" {
		return false
	}
	return !mentionsX16(rest[comma+1:])
}

func mentionsX16(s string) bool {
	for i := 0; i+3 <= len(s); i++ {
		if (s[i] == 'x' || s[i] == 'w') && s[i+1] == '1' && s[i+2] == '6' {
			prevOK := i == 0 || !isIdentChar(s[i-1])
			nextOK := i+3 == len(s) || !isIdentChar(s[i+3])
			if prevOK && nextOK {
				return true
			}
		}
	}
	return false
}

func isIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}
