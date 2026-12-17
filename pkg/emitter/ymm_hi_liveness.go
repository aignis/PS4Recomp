package emitter

import (
	"strconv"
	"strings"
)

// SetYmmHiLiveness enables or disables intra-function backward liveness for v16..v31
// (eliminating dead movi vN.16b, #0) and the intrablock fmov dX, xY + mov vX.d[1], xzr peephole.
func (e *AsmEmitter) SetYmmHiLiveness(on bool) {
	e.ymmHiLiveness = on
}

// SetLdrKillsHi enables or disables treating ldr dN/sN as zeroing vN[127:64] in ymm-hi-liveness.
func (e *AsmEmitter) SetLdrKillsHi(on bool) {
	e.ldrKillsHi = on
}

type asmBlock struct {
	label string
	lines []string
}

type ymmHiOpts struct {
	retLiveMask  uint16
	ldrKillsHi   bool
	calleeLiveIn func(sym string) uint16
}

type ymmHiStats struct {
	removedMovi int
	removedFmov int
}

type cfgBB struct {
	blockIdx int
	start    int
	end      int
	succs    []int
	fallExit bool
	liveIn   uint16
	liveOut  uint16
}

// optimizeYmmHiFunc runs the intrablock fmov+mov.d[1] peephole and intra-function
// backward liveness over v16..v31 to eliminate dead movi vN.16b, #0 instructions.
func optimizeYmmHiFunc(blocks []asmBlock, opts ymmHiOpts) ([]asmBlock, ymmHiStats) {
	var stats ymmHiStats
	out := make([]asmBlock, len(blocks))
	for i, b := range blocks {
		peeped, n := peepholeFmovZeroHi(b.lines)
		stats.removedFmov += n
		out[i] = asmBlock{
			label: b.label,
			lines: peeped,
		}
	}

	bbs := buildFuncCFG(out)
	if len(bbs) == 0 {
		return out, stats
	}

	retLive := opts.retLiveMask & 0x00ff
	// Backward fixed-point over true basic blocks.
	for {
		changed := false
		for bi := len(bbs) - 1; bi >= 0; bi-- {
			bb := &bbs[bi]
			var liveOut uint16
			for _, s := range bb.succs {
				if s < 0 {
					liveOut = 0xffff
				} else {
					liveOut |= bbs[s].liveIn
				}
			}
			if bb.fallExit {
				liveOut |= retLive
			}
			bb.liveOut = liveOut

			live := liveOut
			lines := out[bb.blockIdx].lines
			for li := bb.end - 1; li >= bb.start; li-- {
				live, _ = transferYmmHi(lines[li], live, opts)
			}
			if live != bb.liveIn {
				bb.liveIn = live
				changed = true
			}
		}
		if !changed {
			break
		}
	}

	// Mark dead movi vN.16b, #0 instructions for removal.
	dead := make([][]bool, len(out))
	for i := range out {
		dead[i] = make([]bool, len(out[i].lines))
	}
	for bi := range bbs {
		bb := &bbs[bi]
		live := bb.liveOut
		lines := out[bb.blockIdx].lines
		for li := bb.end - 1; li >= bb.start; li-- {
			var elim bool
			live, elim = transferYmmHi(lines[li], live, opts)
			if elim {
				dead[bb.blockIdx][li] = true
				stats.removedMovi++
			}
		}
	}

	for i := range out {
		if len(out[i].lines) == 0 {
			continue
		}
		filtered := make([]string, 0, len(out[i].lines))
		for li, line := range out[i].lines {
			if !dead[i][li] {
				filtered = append(filtered, line)
			}
		}
		out[i].lines = filtered
	}
	return out, stats
}

// peepholeFmovZeroHi removes `mov vX.d[1], xzr` immediately following `fmov dX, xY`
// (same X, since fmov dX, xY already zeroes bits [127:64] of vX).
func peepholeFmovZeroHi(lines []string) ([]string, int) {
	if len(lines) < 2 {
		return append([]string(nil), lines...), 0
	}
	out := make([]string, 0, len(lines))
	removed := 0
	lastFmovReg := -1

	for _, line := range lines {
		s := stripAsmComment(line)
		if s == "" {
			out = append(out, line)
			continue
		}
		if strings.HasPrefix(s, ".") || strings.HasSuffix(s, ":") {
			lastFmovReg = -1
			out = append(out, line)
			continue
		}
		if lastFmovReg >= 0 {
			if xReg, ok := parseMovVecD1Xzr(s); ok && xReg == lastFmovReg {
				removed++
				lastFmovReg = -1
				continue
			}
		}
		if xReg, ok := parseFmovDFromGPR(s); ok {
			lastFmovReg = xReg
		} else {
			lastFmovReg = -1
		}
		out = append(out, line)
	}
	return out, removed
}

func parseFmovDFromGPR(s string) (int, bool) {
	fields := splitAsmFields(s)
	if len(fields) != 3 || fields[0] != "fmov" {
		return -1, false
	}
	dReg, ok := parseScalarReg(fields[1], 'd')
	if !ok {
		return -1, false
	}
	if !isGPR64(fields[2]) {
		return -1, false
	}
	return dReg, true
}

func parseMovVecD1Xzr(s string) (int, bool) {
	fields := splitAsmFields(s)
	if len(fields) != 3 || fields[0] != "mov" || fields[2] != "xzr" {
		return -1, false
	}
	if !strings.HasSuffix(fields[1], ".d[1]") {
		return -1, false
	}
	base := strings.TrimSuffix(fields[1], ".d[1]")
	vReg, ok := parseScalarReg(base, 'v')
	return vReg, ok
}

func isGPR64(tok string) bool {
	if tok == "xzr" {
		return true
	}
	if len(tok) < 2 || tok[0] != 'x' {
		return false
	}
	n, err := strconv.Atoi(tok[1:])
	return err == nil && n >= 0 && n <= 30
}

func parseScalarReg(tok string, prefix byte) (int, bool) {
	if len(tok) < 2 || tok[0] != prefix {
		return -1, false
	}
	n, err := strconv.Atoi(tok[1:])
	if err != nil || n < 0 || n > 31 {
		return -1, false
	}
	return n, true
}

func buildFuncCFG(blocks []asmBlock) []cfgBB {
	var bbs []cfgBB
	labelToBB := make(map[string]int, len(blocks)*2)

	type rawEdge struct {
		fromBB int
		target string
	}
	var pendingEdges []rawEdge

	for bi, blk := range blocks {
		startBB := len(bbs)
		if blk.label != "" {
			labelToBB[blk.label] = startBB
		}
		curStart := 0
		endedByTerm := false

		flushBB := func(end int, term bool, condTarget, uncondTarget string) {
			idx := len(bbs)
			bbs = append(bbs, cfgBB{
				blockIdx: bi,
				start:    curStart,
				end:      end,
			})
			if condTarget != "" {
				pendingEdges = append(pendingEdges, rawEdge{fromBB: idx, target: condTarget})
			}
			if uncondTarget != "" {
				pendingEdges = append(pendingEdges, rawEdge{fromBB: idx, target: uncondTarget})
			}
			endedByTerm = term
			curStart = end
		}

		for li, raw := range blk.lines {
			s := stripAsmComment(raw)
			if s == "" || strings.HasPrefix(s, ".") {
				continue
			}
			if strings.HasSuffix(s, ":") {
				lbl := strings.TrimSuffix(s, ":")
				if li > curStart {
					prevIdx := len(bbs)
					flushBB(li, false, "", "")
					bbs[prevIdx].succs = append(bbs[prevIdx].succs, len(bbs))
				}
				labelToBB[lbl] = len(bbs)
				endedByTerm = false
				continue
			}

			kind, target := classifyBranch(s)
			switch kind {
			case branchUncondLocal:
				flushBB(li+1, true, "", target)
			case branchExit:
				flushBB(li+1, true, "", "")
			case branchCondLocal:
				idx := len(bbs)
				flushBB(li+1, false, target, "")
				bbs[idx].succs = append(bbs[idx].succs, idx+1)
			}
		}

		if curStart < len(blk.lines) || (!endedByTerm && startBB == len(bbs)) {
			idx := len(bbs)
			flushBB(len(blk.lines), false, "", "")
			if bi+1 < len(blocks) {
				bbs[idx].succs = append(bbs[idx].succs, idx+1)
			} else {
				bbs[idx].fallExit = true
			}
		} else if !endedByTerm && len(bbs) > startBB {
			last := len(bbs) - 1
			if bi+1 < len(blocks) {
				// Last instruction was a conditional branch at the end of blk;
				// its fallthrough edge already points to last+1.
			} else {
				// Conditional branch at the very end of the last block falls through to epilogue.
				lastBB := &bbs[last]
				filtered := lastBB.succs[:0]
				for _, s := range lastBB.succs {
					if s < len(bbs) {
						filtered = append(filtered, s)
					} else {
						lastBB.fallExit = true
					}
				}
				lastBB.succs = filtered
			}
		}
	}

	for _, e := range pendingEdges {
		if targetBB, ok := labelToBB[e.target]; ok {
			bbs[e.fromBB].succs = append(bbs[e.fromBB].succs, targetBB)
		} else {
			bbs[e.fromBB].succs = append(bbs[e.fromBB].succs, -1)
		}
	}
	return bbs
}

type branchKind uint8

const (
	branchNone branchKind = iota
	branchUncondLocal
	branchCondLocal
	branchExit
)

func classifyBranch(s string) (branchKind, string) {
	fields := splitAsmFields(s)
	if len(fields) == 0 {
		return branchNone, ""
	}
	op := fields[0]
	switch {
	case op == "ret":
		return branchExit, ""
	case op == "br":
		return branchExit, ""
	case op == "b" && len(fields) >= 2:
		tgt := fields[1]
		if strings.HasPrefix(tgt, "L_") {
			return branchUncondLocal, tgt
		}
		return branchExit, ""
	case strings.HasPrefix(op, "b.") && len(fields) >= 2:
		if strings.HasPrefix(fields[1], "L_") {
			return branchCondLocal, fields[1]
		}
		return branchNone, ""
	case (op == "cbz" || op == "cbnz") && len(fields) >= 3:
		if strings.HasPrefix(fields[2], "L_") {
			return branchCondLocal, fields[2]
		}
		return branchNone, ""
	case (op == "tbz" || op == "tbnz") && len(fields) >= 4:
		if strings.HasPrefix(fields[3], "L_") {
			return branchCondLocal, fields[3]
		}
		return branchNone, ""
	}
	return branchNone, ""
}

// transferYmmHi computes liveBefore from liveAfter for a single ARM64 instruction,
// returning (liveBefore, eliminateMovi).
func transferYmmHi(raw string, liveAfter uint16, opts ymmHiOpts) (uint16, bool) {
	s := stripAsmComment(raw)
	if s == "" || strings.HasPrefix(s, ".") || strings.HasSuffix(s, ":") {
		return liveAfter, false
	}
	fields := splitAsmFields(s)
	if len(fields) == 0 {
		return liveAfter, false
	}
	op := fields[0]

	// Target: movi vN.16b, #0 (N in 16..31)
	if n, ok := parseMoviZero16BHi(fields); ok {
		bit := uint16(1) << uint(n-16)
		if liveAfter&bit == 0 {
			return liveAfter, true
		}
		return liveAfter &^ bit, false
	}

	// Control-flow / ABI boundaries.
	switch op {
	case "br":
		// T4831: br is also used for intra-function jump tables (switch).
		return 0xffff, false
	case "b":
		if len(fields) >= 2 {
			tgt := fields[1]
			if tgt == "_recomp_indirect_jump" {
				// T4831: _recomp_indirect_jump may land mid-function.
				return 0xffff, false
			}
			if strings.HasPrefix(tgt, "_fn_") || strings.HasPrefix(tgt, "_recomp_") {
				return 0x00ff, false
			}
			if strings.HasPrefix(tgt, "L_") {
				return liveAfter, false
			}
		}
		return 0xffff, false
	case "blr":
		return 0x00ff, false
	case "bl":
		return 0x00ff, false
	case "ret":
		return 0x00ff, false
	}

	// Fast path: if no high SIMD register (16..31) is mentioned, nothing changes.
	allHi := scanAllHiVecRegs(s)
	if allHi == 0 {
		return liveAfter, false
	}

	// Pure-write instructions overwrite full 128-bit vN/qN (and dN/sN for ldr when ldrKillsHi) without reading destination.
	kills := pureWriteKills(op, fields, opts.ldrKillsHi)
	reads := allHi &^ kills
	// If any destination register also appears in a source operand, it is read too.
	if kills != 0 {
		srcStart := 2
		if op == "ldp" {
			srcStart = 3
		}
		for i := srcStart; i < len(fields); i++ {
			reads |= scanAllHiVecRegs(fields[i])
		}
	}
	return (liveAfter &^ kills) | reads, false
}

func parseMoviZero16BHi(fields []string) (int, bool) {
	if len(fields) != 3 || fields[0] != "movi" || fields[2] != "#0" {
		return -1, false
	}
	if !strings.HasSuffix(fields[1], ".16b") {
		return -1, false
	}
	base := strings.TrimSuffix(fields[1], ".16b")
	n, ok := parseScalarReg(base, 'v')
	if !ok || n < 16 || n > 31 {
		return -1, false
	}
	return n, true
}

func pureWriteKills(op string, fields []string, ldrKillsHi bool) uint16 {
	if len(fields) < 3 {
		return 0
	}
	switch op {
	case "ldr":
		if n, ok := parseScalarReg(fields[1], 'q'); ok && n >= 16 {
			return 1 << uint(n-16)
		}
		if ldrKillsHi {
			if n, ok := parseScalarReg(fields[1], 'd'); ok && n >= 16 {
				return 1 << uint(n-16)
			}
			if n, ok := parseScalarReg(fields[1], 's'); ok && n >= 16 {
				return 1 << uint(n-16)
			}
		}
	case "ldp":
		if len(fields) >= 4 {
			var k uint16
			if n1, ok := parseScalarReg(fields[1], 'q'); ok && n1 >= 16 {
				k |= 1 << uint(n1-16)
			}
			if n2, ok := parseScalarReg(fields[2], 'q'); ok && n2 >= 16 {
				k |= 1 << uint(n2-16)
			}
			return k
		}
	case "fmov":
		if n, ok := parseScalarReg(fields[1], 'd'); ok && n >= 16 {
			return 1 << uint(n-16)
		}
		if n, ok := parseScalarReg(fields[1], 's'); ok && n >= 16 {
			return 1 << uint(n-16)
		}
	case "movi", "mov", "orr", "eor", "and", "bic", "orn",
		"fadd", "fsub", "fmul", "fdiv", "add", "sub", "mul",
		"tbl", "trn1", "trn2", "zip1", "zip2", "uzp1", "uzp2", "ext", "dup",
		"scvtf", "ucvtf", "fcvtzs", "fcvtzu", "abs", "neg",
		"cmeq", "cmgt", "cmge", "fcmeq", "fcmgt", "fcmge",
		"umax", "umin", "smax", "smin", "addp", "faddp",
		"ushl", "sshl", "shl", "ushr", "sshr", "urhadd":
		if n, ok := parseFullVecReg(fields[1]); ok && n >= 16 {
			return 1 << uint(n-16)
		}
	}
	return 0
}

func parseFullVecReg(tok string) (int, bool) {
	dot := strings.IndexByte(tok, '.')
	if dot < 2 {
		return -1, false
	}
	arr := tok[dot+1:]
	switch arr {
	case "16b", "8h", "4s", "2d":
		return parseScalarReg(tok[:dot], 'v')
	default:
		return -1, false
	}
}

func scanAllHiVecRegs(s string) uint16 {
	var mask uint16
	for i := 0; i < len(s); i++ {
		c := s[i]
		if c != 'v' && c != 'q' && c != 'd' && c != 's' && c != 'h' && c != 'b' {
			continue
		}
		if i > 0 && isIdentChar(s[i-1]) {
			continue
		}
		if i+2 >= len(s) {
			continue
		}
		d0, d1 := s[i+1], s[i+2]
		if d0 < '1' || d0 > '3' || d1 < '0' || d1 > '9' {
			continue
		}
		if i+3 < len(s) && isIdentChar(s[i+3]) {
			continue
		}
		n := int(d0-'0')*10 + int(d1-'0')
		if n >= 16 && n <= 31 {
			mask |= 1 << uint(n-16)
		}
	}
	return mask
}

func stripAsmComment(line string) string {
	if idx := strings.Index(line, "//"); idx >= 0 {
		line = line[:idx]
	}
	return strings.TrimSpace(line)
}

func splitAsmFields(s string) []string {
	s = strings.ReplaceAll(s, ",", " ")
	return strings.Fields(s)
}
