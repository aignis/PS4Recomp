// Re-emit a saved chunk from the original guest bytes and saved block boundaries.
// This intentionally preserves the replay corpus as a reference, including its CFG.
package main

import (
	"bufio"
	"bytes"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"golang.org/x/arch/x86/x86asm"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/elfloader"
	"ps4-recomp/pkg/emitter"
	"ps4-recomp/pkg/lifter"
)

func must(err error) {
	if err != nil {
		panic(err)
	}
}
func address(s string) uint64 { v, err := strconv.ParseUint(s, 16, 64); must(err); return v }

type options struct {
	tso, inlineHostCtx, ymmMaskScratch, eflagsCallDead, foldEaX16, coalesceX26Stack, ymmHiLiveness, simdMovmsk, noNoopMov, ldrKillsHi, memOperandScratch, recordUnsupported, metadataOnly bool
}

func parseOptions(args []string) (options, []string, error) {
	var o options
	fs := flag.NewFlagSet("me1-cpu-check", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.tso, "tso", true, "order ordinary guest memory; LOCK and implicit atomics are always preserved")
	fs.BoolVar(&o.inlineHostCtx, "inline-host-ctx", false, "inline Switch TLS host-context lookup without bl/stack spill (F2b.1)")
	fs.BoolVar(&o.ymmMaskScratch, "ymm-mask-scratch", false, "use per-function YMM register mask to pick free v16..v31 scratch without stack spill (F2b.2)")
	fs.BoolVar(&o.eflagsCallDead, "eflags-call-dead", false, "kill dead EFLAGS across CALL/RET/tail-call except live-in functions and enable CarryDead/SkipFlags")
	fs.BoolVar(&o.foldEaX16, "fold-ea-x16", false, "fold intrablock x16 effective-address patterns")
	fs.BoolVar(&o.coalesceX26Stack, "coalesce-x26-stack", false, "coalesce consecutive intrablock x26 guest-stack PUSH/POP streaks")
	fs.BoolVar(&o.ymmHiLiveness, "ymm-hi-liveness", false, "eliminate dead movi v16..v31.16b, #0 via intra-function backward liveness and fmov+mov.d[1] peephole")
	fs.BoolVar(&o.simdMovmsk, "simd-movmsk", false, "use NEON bit-pack lowering for MOVMSKPS/VMOVMSKPS")
	fs.BoolVar(&o.noNoopMov, "no-noop-mov", false, "skip redundant mov vD.16b, vD.16b in liftAvxScalarAlu")
	fs.BoolVar(&o.ldrKillsHi, "ldr-kills-hi", false, "treat ldr dN/sN as zeroing vN[127:64] in ymm-hi-liveness")
	fs.BoolVar(&o.memOperandScratch, "mem-operand-scratch", false, "use a free scratch register instead of spilling q30 on memory operands in fixUpperHalves")
	fs.BoolVar(&o.recordUnsupported, "record-unsupported", false, "record unsupported instructions")
	fs.BoolVar(&o.metadataOnly, "metadata-only", false, "restore metadata without emitting code")
	err := fs.Parse(args)
	return o, fs.Args(), err
}

func main() {
	o, args, err := parseOptions(os.Args[1:])
	must(err)
	if len(args) != 3 {
		panic("usage: me1-cpu-check [-tso=true|false] [--metadata-only] [--record-unsupported] guest_image.bin source.s-or-dir output-dir")
	}

	image, err := os.ReadFile(args[0])
	must(err)
	st, err := os.Stat(args[1])
	must(err)
	sources := []string{args[1]}
	if st.IsDir() {
		sources, err = filepath.Glob(filepath.Join(args[1], "code_*.s"))
		must(err)
		if len(sources) == 0 {
			panic("empty corpus")
		}
	}
	for _, source := range sources {
		out := args[2]
		if st.IsDir() {
			out = filepath.Join(out, strings.TrimSuffix(filepath.Base(source), ".s"))
		}
		reemit(image, source, out, o.recordUnsupported, o.metadataOnly, o.tso, o.inlineHostCtx, o.ymmMaskScratch, o.eflagsCallDead, o.foldEaX16, o.coalesceX26Stack, o.ymmHiLiveness, o.simdMovmsk, o.noNoopMov, o.ldrKillsHi, o.memOperandScratch)
	}
}
func reemit(image []byte, source, out string, recordUnsupported, metadataOnly, tso, inlineHostCtx, ymmMaskScratch, eflagsCallDead, foldEaX16, coalesceX26Stack, ymmHiLiveness, simdMovmsk, noNoopMov, ldrKillsHi, memOperandScratch bool) {
	file, err := os.Open(source)
	must(err)
	defer file.Close()
	functions := map[uint64]*disasm.Function{}
	known := map[uint64]bool{}
	var funcs []disasm.ReachableFunc
	var fn *disasm.Function
	var block *disasm.BasicBlock
	fnRE := regexp.MustCompile(`^_fn_0x([0-9a-f]+):$`)
	blockRE := regexp.MustCompile(`^L_fn_0x[0-9a-f]+_loc_0x([0-9a-f]+):$`)
	instRE := regexp.MustCompile(`^    // 0x([0-9a-f]+): `)
	refRE := regexp.MustCompile(`_fn_0x([0-9a-f]+)`)
	raw, err := os.ReadFile(source)
	must(err)
	hook := regexp.MustCompile(`(?m)^    // PF BEGIN\n    stp x29, x30, \[sp, #-16\]!\n    bl pf_bridge\n    \.word [0-9]+, 0\n    \.quad [0-9]+\n    ldp x29, x30, \[sp\], #16\n    // PF END\n`)
	raw = hook.ReplaceAll(raw, nil)
	if bytes.Contains(raw, []byte("pf_bridge")) || bytes.Contains(raw, []byte("PF BEGIN")) {
		panic("uncertified profiler hook")
	}
	raw = regexp.MustCompile(`(?m)^\.pushsection \.me1.cpuabi[^\n]*\n\.asciz "ME1CPU2:[^"\n]+"\n\.popsection\n`).ReplaceAll(raw, nil)
	scanner := bufio.NewScanner(bytes.NewReader(raw))
	count := 0
	savedBodies := map[uint64][]string{}
	for scanner.Scan() {
		line := scanner.Text()
		for _, ref := range refRE.FindAllStringSubmatch(line, -1) {
			known[address(ref[1])] = true
		}
		if fn != nil && !strings.HasPrefix(line, ".globl ") && !fnRE.MatchString(line) {
			savedBodies[fn.EntryAddr] = append(savedBodies[fn.EntryAddr], line)
		}
		if m := fnRE.FindStringSubmatch(line); m != nil {
			pc := address(m[1])
			fn = &disasm.Function{EntryAddr: pc, Name: fmt.Sprintf("fn_%x", pc), Blocks: map[uint64]*disasm.BasicBlock{}}
			functions[pc] = fn
			funcs = append(funcs, disasm.ReachableFunc{Addr: pc})
			block = nil
		} else if m := blockRE.FindStringSubmatch(line); m != nil {
			pc := address(m[1])
			block = &disasm.BasicBlock{StartAddr: pc}
			fn.Blocks[pc] = block
			fn.BlockOrder = append(fn.BlockOrder, pc)
		} else if m := instRE.FindStringSubmatch(line); m != nil {
			pc := address(m[1])
			if pc >= uint64(len(image)) {
				panic("instruction outside guest image")
			}
			inst, err := disasm.Decode(image[pc:])
			must(err)
			if block == nil {
				panic("instruction outside saved basic block")
			}
			block.Insts = append(block.Insts, disasm.Instruction{Address: pc, Inst: inst})
			block.EndAddr = pc + uint64(inst.Len)
			if block.EndAddr > fn.EndAddr {
				fn.EndAddr = block.EndAddr
			}
			for _, a := range inst.Args {
				if r, ok := a.(x86asm.Reg); ok && r >= x86asm.Y0 && r <= x86asm.Y15 {
					fn.UsesYmm = true
					fn.YmmMask |= 1 << uint(r-x86asm.Y0)
				}
			}
			count++
		}
	}
	must(scanner.Err())
	tables, err := restoreJumpTables(raw, functions)
	must(err)
	must(os.MkdirAll(out, 0755))
	metadata, err := json.MarshalIndent(tables, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(out, "jump-tables.json"), metadata, 0644))
	if metadataOnly {
		fmt.Printf("METADATA_PASS source=%s functions=%d tables=%d\n", source, len(funcs), len(tables))
		return
	}
	// Successor boundaries and instructions originate in the existing emitted CFG.
	// Only proven-dead PF emission is removed; other flag annotations stay conservative.
	liveInProtected := 0
	if eflagsCallDead {
		liveInProtected = disasm.AnalyzeCallEflagsLiveness(functions, func(pc uint64) bool { return known[pc] })
	} else {
		for _, fn := range functions {
			disasm.AnalyzeParityLiveness(fn, func(pc uint64) bool { return known[pc] })
		}
	}
	l := lifter.NewArm64Lifter(known)
	l.SetTSO(tso)
	l.SetInlineHostCtx(inlineHostCtx)
	l.SetYmmMaskScratch(ymmMaskScratch)
	l.SetEflagsCallDead(eflagsCallDead)
	l.SetSimdMovmsk(simdMovmsk)
	l.SetNoNoopMov(noNoopMov)
	l.SetMemOperandScratch(memOperandScratch)
	d := &disasm.Disassembler{Functions: functions}
	e := emitter.NewAsmEmitter(&elfloader.LoadedELF{}, d, l)
	e.SetFoldEaX16(foldEaX16)
	e.SetCoalesceX26Stack(coalesceX26Stack)
	e.SetYmmHiLiveness(ymmHiLiveness)
	e.SetLdrKillsHi(ldrKillsHi)
	e.Funcs = funcs
	e.ChunkSize = len(funcs)
	e.Workers = 1
	must(os.MkdirAll(out, 0755))
	_, err = e.EmitChunkedAsm(out, 1<<30)
	must(err)
	p := filepath.Join(out, "code_000.s")
	b, err := os.ReadFile(p)
	must(err)
	// Reuse flag-neutral historical shim bodies: no x86 instruction stream exists here.
	stubCount := 0
	for _, f := range funcs {
		if len(functions[f.Addr].BlockOrder) != 0 {
			continue
		}
		lines := savedBodies[f.Addr]
		ops := []string{}
		for _, line := range lines {
			line = strings.TrimSpace(line)
			if line == "" || strings.HasPrefix(line, "//") {
				continue
			}
			ops = append(ops, line)
		}
		valid := validSavedShim(ops, f.Addr)
		if !valid {
			panic(fmt.Sprintf("unclassified instructionless function 0x%x: %v", f.Addr, ops))
		}
		label := fmt.Sprintf("_fn_0x%x:", f.Addr)
		text := string(b)
		start := strings.Index(text, label)
		if start < 0 {
			panic("lost function")
		}
		end := strings.Index(text[start:], "\n.globl ")
		if end < 0 {
			end = len(text)
		} else {
			end += start
		}
		text = text[:start] + label + "\n" + strings.Join(lines, "\n") + "\n" + text[end:]
		b = []byte(text)
		stubCount++
	}
	must(os.WriteFile(p, b, 0644))
	unsupported := strings.Count(string(b), "_recomp_unsupported_instruction")

	if unsupported > 0 && !recordUnsupported {
		panic("unsupported helper remains in re-lifted chunk")
	}
	target := filepath.Join(out, filepath.Base(source))
	if p != target {
		must(os.Rename(p, target))
	}
	report := map[string]interface{}{"tso": tso, "inline_host_ctx": inlineHostCtx, "ymm_mask_scratch": ymmMaskScratch, "eflags_call_dead": eflagsCallDead, "fold_ea_x16": foldEaX16, "coalesce_x26_stack": coalesceX26Stack, "ymm_hi_liveness": ymmHiLiveness, "live_in_protected": liveInProtected, "jump_tables": tables, "source": source, "functions": len(funcs), "flag_neutral_saved_shims": stubCount, "instructions": count, "unsupported_references": unsupported, "output": target, "PF_liveness": "conservative fixed-point", "CF_OF_AF_conservative": true, "CFG": "saved instruction/block boundaries; not rediscovered"}
	encoded, err := json.MarshalIndent(report, "", "  ")
	must(err)
	must(os.WriteFile(filepath.Join(out, "relift.json"), encoded, 0644))
	status := "RELIFT_PASS"
	if unsupported > 0 {
		status = "RELIFT_WITH_UNSUPPORTED"
	}
	fmt.Printf("%s functions=%d instructions=%d unsupported_references=%d output=%s\n", status, len(funcs), count, unsupported, target)
}

// validSavedShim accepts only complete flag-neutral bridge stubs.
func validSavedShim(ops []string, addr uint64) bool {
	if len(ops) < 4 || len(ops) > 7 || ops[len(ops)-1] != "b    _recomp_call_shim" {
		return false
	}
	var symbol string
	switch {
	case strings.HasPrefix(ops[0], "adrp x0, _shim_") && strings.HasSuffix(ops[0], "@PAGE"):
		symbol = strings.TrimSuffix(strings.TrimPrefix(ops[0], "adrp x0, "), "@PAGE")
		if ops[1] != "add  x0, x0, "+symbol+"@PAGEOFF" {
			return false
		}
	case strings.HasPrefix(ops[0], "adrp x0, _shim_") || strings.HasPrefix(ops[0], "adrp x0, :pg_hi21:_shim_"):
		symbol = strings.TrimPrefix(strings.TrimPrefix(ops[0], "adrp x0, "), ":pg_hi21:")
		if ops[1] != "add  x0, x0, :lo12:"+symbol && ops[1] != "add  x0, x0, #:lo12:"+symbol {
			return false
		}
	default:
		return false
	}
	if !regexp.MustCompile(`^_shim_[A-Za-z0-9_]+$`).MatchString(symbol) {
		return false
	}
	first := regexp.MustCompile(`^movz x1, #0x([0-9a-f]{1,4})$`).FindStringSubmatch(ops[2])
	if first == nil {
		return false
	}
	value, err := strconv.ParseUint(first[1], 16, 16)
	if err != nil {
		return false
	}
	previousShift := uint64(0)
	for _, op := range ops[3 : len(ops)-1] {
		m := regexp.MustCompile(`^movk x1, #0x([0-9a-f]{1,4}), lsl #(16|32|48)$`).FindStringSubmatch(op)
		if m == nil {
			return false
		}
		chunk, err := strconv.ParseUint(m[1], 16, 16)
		if err != nil {
			return false
		}
		shift, err := strconv.ParseUint(m[2], 10, 8)
		if err != nil || shift <= previousShift {
			return false
		}
		value |= chunk << shift
		previousShift = shift
	}
	return value == addr
}
