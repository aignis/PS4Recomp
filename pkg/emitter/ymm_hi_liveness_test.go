package emitter

import (
	"reflect"
	"testing"
)

func TestYmmHiLivenessDeadInBB(t *testing.T) {
	in := []asmBlock{
		{
			label: "L_fn_0x1_loc_0x1",
			lines: []string{
				"    movi v16.16b, #0",
				"    movi v24.16b, #0",
				"    ldr q16, [x28, #0x10]",
				"    ret",
			},
		},
	}
	got, stats := optimizeYmmHiFunc(in, ymmHiOpts{retLiveMask: 0})
	want := []asmBlock{
		{
			label: "L_fn_0x1_loc_0x1",
			lines: []string{
				"    ldr q16, [x28, #0x10]",
				"    ret",
			},
		},
	}
	if !reflect.DeepEqual(got, want) || stats.removedMovi != 2 {
		t.Fatalf("got=%+v stats=%+v want=%+v", got, stats, want)
	}
}

func TestYmmHiLivenessMultiBlockCFG(t *testing.T) {
	in := []asmBlock{
		{
			label: "L_fn_0x2_loc_0x1",
			lines: []string{
				"    movi v17.16b, #0",
				"    movi v18.16b, #0",
				"    cbz x0, L_fn_0x2_loc_0x3",
			},
		},
		{
			label: "L_fn_0x2_loc_0x2",
			lines: []string{
				"    fadd v17.4s, v0.4s, v1.4s",
				"    b L_fn_0x2_loc_0x4",
			},
		},
		{
			label: "L_fn_0x2_loc_0x3",
			lines: []string{
				"    ldr q17, [x28, #0x20]",
				"    fadd v0.4s, v18.4s, v0.4s",
			},
		},
		{
			label: "L_fn_0x2_loc_0x4",
			lines: []string{
				"    ret",
			},
		},
	}
	got, stats := optimizeYmmHiFunc(in, ymmHiOpts{retLiveMask: 0})
	// v17 is overwritten in both loc_0x2 and loc_0x3 -> dead in loc_0x1.
	// v18 is read in loc_0x3 -> live in loc_0x1.
	wantLoc1 := []string{
		"    movi v18.16b, #0",
		"    cbz x0, L_fn_0x2_loc_0x3",
	}
	if !reflect.DeepEqual(got[0].lines, wantLoc1) || stats.removedMovi != 1 {
		t.Fatalf("loc_0x1 got=%v stats=%+v want=%v", got[0].lines, stats, wantLoc1)
	}
}

func TestYmmHiLivenessTailJumpAndCalls(t *testing.T) {
	in := []asmBlock{
		{
			label: "L_fn_0x3_loc_0x1",
			lines: []string{
				"    movi v16.16b, #0",
				"    movi v24.16b, #0",
				"    bl _fn_0x99",
				"    movi v17.16b, #0",
				"    movi v25.16b, #0",
				"    blr x16",
				"    movi v18.16b, #0",
				"    movi v26.16b, #0",
				"    b _fn_0xaa",
			},
		},
	}
	opts := ymmHiOpts{
		calleeLiveIn: func(sym string) uint16 {
			if sym == "_fn_0x99" {
				return 0 // callee does not use YMM0..7
			}
			return 0x00ff
		},
	}
	got, stats := optimizeYmmHiFunc(in, opts)
	// T4832: bl, blr, b _fn_* and ret always keep v16..v23 live (0x00FF) and kill v24..v31.
	want := []string{
		"    movi v16.16b, #0",
		"    bl _fn_0x99",
		"    movi v17.16b, #0",
		"    blr x16",
		"    movi v18.16b, #0",
		"    b _fn_0xaa",
	}
	if !reflect.DeepEqual(got[0].lines, want) || stats.removedMovi != 3 {
		t.Fatalf("got=%v stats=%+v want=%v", got[0].lines, stats, want)
	}

	retIn := []asmBlock{
		{
			label: "L_fn_0x4_loc_0x1",
			lines: []string{
				"    movi v19.16b, #0",
				"    movi v27.16b, #0",
				"    ret",
			},
		},
	}
	retGot, retStats := optimizeYmmHiFunc(retIn, ymmHiOpts{retLiveMask: 0})
	retWant := []string{
		"    movi v19.16b, #0",
		"    ret",
	}
	if !reflect.DeepEqual(retGot[0].lines, retWant) || retStats.removedMovi != 1 {
		t.Fatalf("ret got=%v stats=%+v want=%v", retGot[0].lines, retStats, retWant)
	}
}

func TestYmmHiLivenessSwitchBrPreservesAll(t *testing.T) {
	// T4831: switch via br (and b _recomp_indirect_jump) must keep v16..v31 (0xFFFF) live,
	// so movi v24.16b, #0 before br is NOT eliminated.
	in := []asmBlock{
		{
			label: "L_fn_0x4_loc_0x1",
			lines: []string{
				"    movi v24.16b, #0",
				"    br x16",
			},
		},
		{
			label: "L_fn_0x4_loc_0x2",
			lines: []string{
				"    fadd v0.4s, v24.4s, v1.4s",
				"    ret",
			},
		},
		{
			label: "L_fn_0x4_loc_0x3",
			lines: []string{
				"    movi v25.16b, #0",
				"    b _recomp_indirect_jump",
			},
		},
	}
	got, stats := optimizeYmmHiFunc(in, ymmHiOpts{retLiveMask: 0})
	if !reflect.DeepEqual(got, in) || stats.removedMovi != 0 {
		t.Fatalf("expected br and _recomp_indirect_jump to preserve v24/v25: got=%+v stats=%+v", got, stats)
	}
}

func TestYmmHiLivenessFmovPeephole(t *testing.T) {
	in := []asmBlock{
		{
			label: "L_fn_0x5_loc_0x1",
			lines: []string{
				"    fmov d28, x16",
				"    mov v28.d[1], xzr",
				"    fmov d0, x2",
				"    mov   v1.d[1], xzr",
				"    fmov d3, x4",
				"    add x0, x0, #1",
				"    mov v3.d[1], xzr",
				"    ret",
			},
		},
	}
	got, stats := optimizeYmmHiFunc(in, ymmHiOpts{retLiveMask: 0})
	want := []asmBlock{
		{
			label: "L_fn_0x5_loc_0x1",
			lines: []string{
				"    fmov d28, x16",
				"    fmov d0, x2",
				"    mov   v1.d[1], xzr",
				"    fmov d3, x4",
				"    add x0, x0, #1",
				"    mov v3.d[1], xzr",
				"    ret",
			},
		},
	}
	if !reflect.DeepEqual(got, want) || stats.removedFmov != 1 {
		t.Fatalf("got=%+v stats=%+v want=%+v", got, stats, want)
	}
}

func TestYmmHiLivenessFlagDefaultOff(t *testing.T) {
	e := &AsmEmitter{}
	if e.ymmHiLiveness {
		t.Fatalf("expected ymmHiLiveness default false")
	}
	if e.ldrKillsHi {
		t.Fatalf("expected ldrKillsHi default false")
	}
	e.SetYmmHiLiveness(true)
	if !e.ymmHiLiveness {
		t.Fatalf("expected ymmHiLiveness true after SetYmmHiLiveness(true)")
	}
	e.SetLdrKillsHi(true)
	if !e.ldrKillsHi {
		t.Fatalf("expected ldrKillsHi true after SetLdrKillsHi(true)")
	}
}

func TestLdrKillsHi(t *testing.T) {
	in := []asmBlock{
		{
			label: "L_fn_0x1_loc_0x1",
			lines: []string{
				"    movi v16.16b, #0",
				"    movi v17.16b, #0",
				"    ldr s16, [x28, x16]",
				"    ldr d17, [x28, x16]",
				"    fadd v0.4s, v0.4s, v16.4s",
				"    fadd v1.4s, v1.4s, v17.4s",
				"    ret",
			},
		},
	}
	// Default off: s16/d17 loads do not kill v16/v17 hi, so movi stays.
	gotOff, statsOff := optimizeYmmHiFunc(in, ymmHiOpts{retLiveMask: 0, ldrKillsHi: false})
	if statsOff.removedMovi != 0 || len(gotOff[0].lines) != len(in[0].lines) {
		t.Fatalf("expected 0 removed when ldrKillsHi=false, got stats=%+v", statsOff)
	}
	// Enabled: both movi v16.16b, #0 and movi v17.16b, #0 are dead before ldr s16/d17.
	gotOn, statsOn := optimizeYmmHiFunc(in, ymmHiOpts{retLiveMask: 0, ldrKillsHi: true})
	if statsOn.removedMovi != 2 || len(gotOn[0].lines) != len(in[0].lines)-2 {
		t.Fatalf("expected 2 removed when ldrKillsHi=true, got stats=%+v lines=%v", statsOn, gotOn[0].lines)
	}
}
