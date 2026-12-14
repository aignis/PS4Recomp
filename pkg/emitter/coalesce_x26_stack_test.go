package emitter

import (
	"reflect"
	"strings"
	"testing"
)

func syntheticPush(regs ...string) []string {
	var out []string
	for _, r := range regs {
		out = append(out, "    sub x26, x26, #8", "    str "+r+", [x28, x26]")
	}
	return out
}

func syntheticPop(regs ...string) []string {
	var out []string
	for _, r := range regs {
		out = append(out, "    ldr "+r+", [x28, x26]", "    add x26, x26, #8")
	}
	return out
}

func TestCoalesceX26StackPatterns(t *testing.T) {
	killX16 := "    mov x16, x0"

	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "push_n2",
			in:   append(syntheticPush("x19", "x20"), killX16),
			want: []string{
				"    sub x26, x26, #16",
				"    add x16, x28, x26",
				"    stp x20, x19, [x16, #0]",
				killX16,
			},
		},
		{
			name: "push_n3_with_xzr",
			in:   append(syntheticPush("x1", "xzr", "x3"), killX16),
			want: []string{
				"    sub x26, x26, #24",
				"    add x16, x28, x26",
				"    stp x3, xzr, [x16, #0]",
				"    str x1, [x16, #16]",
				killX16,
			},
		},
		{
			name: "push_n4",
			in:   append(syntheticPush("x19", "x20", "x21", "x22"), killX16),
			want: []string{
				"    sub x26, x26, #32",
				"    add x16, x28, x26",
				"    stp x22, x21, [x16, #0]",
				"    stp x20, x19, [x16, #16]",
				killX16,
			},
		},
		{
			name: "push_n5",
			in:   append(syntheticPush("x19", "x20", "x21", "x22", "x23"), killX16),
			want: []string{
				"    sub x26, x26, #40",
				"    add x16, x28, x26",
				"    stp x23, x22, [x16, #0]",
				"    stp x21, x20, [x16, #16]",
				"    str x19, [x16, #32]",
				killX16,
			},
		},
		{
			name: "push_n6",
			in:   append(syntheticPush("x19", "x20", "x21", "x22", "x23", "x24"), killX16),
			want: []string{
				"    sub x26, x26, #48",
				"    add x16, x28, x26",
				"    stp x24, x23, [x16, #0]",
				"    stp x22, x21, [x16, #16]",
				"    stp x20, x19, [x16, #32]",
				killX16,
			},
		},
		{
			name: "pop_n2",
			in:   append(syntheticPop("x20", "x19"), killX16),
			want: []string{
				"    add x16, x28, x26",
				"    add x26, x26, #16",
				"    ldp x20, x19, [x16, #0]",
				killX16,
			},
		},
		{
			name: "pop_n3",
			in:   append(syntheticPop("x21", "x20", "x19"), killX16),
			want: []string{
				"    add x16, x28, x26",
				"    add x26, x26, #24",
				"    ldp x21, x20, [x16, #0]",
				"    ldr x19, [x16, #16]",
				killX16,
			},
		},
		{
			name: "pop_n6",
			in:   append(syntheticPop("x24", "x23", "x22", "x21", "x20", "x19"), killX16),
			want: []string{
				"    add x16, x28, x26",
				"    add x26, x26, #48",
				"    ldp x24, x23, [x16, #0]",
				"    ldp x22, x21, [x16, #16]",
				"    ldp x20, x19, [x16, #32]",
				killX16,
			},
		},
		{
			name: "pop_rt_eq_rt2_n2_skipped",
			in:   append(syntheticPop("x0", "x0"), killX16),
			want: append(syntheticPop("x0", "x0"), killX16),
		},
		{
			name: "pop_rt_eq_rt2_n3_avoids_illegal_ldp",
			in:   append(syntheticPop("x0", "x0", "x1"), killX16),
			want: []string{
				"    add x16, x28, x26",
				"    add x26, x26, #24",
				"    ldr x0, [x16, #0]",
				"    ldp x0, x1, [x16, #8]",
				killX16,
			},
		},
		{
			name: "forbidden_regs_break_streak",
			in: []string{
				"    sub x26, x26, #8",
				"    str x1, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x26, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x28, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x16, [x28, x26]",
				"    sub x26, x26, #8",
				"    str sp, [x28, x26]",
				"    ldr xzr, [x28, x26]",
				"    add x26, x26, #8",
				"    ldr x2, [x28, x26]",
				"    add x26, x26, #8",
				killX16,
			},
			want: []string{
				"    sub x26, x26, #8",
				"    str x1, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x26, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x28, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x16, [x28, x26]",
				"    sub x26, x26, #8",
				"    str sp, [x28, x26]",
				"    ldr xzr, [x28, x26]",
				"    add x26, x26, #8",
				"    ldr x2, [x28, x26]",
				"    add x26, x26, #8",
				killX16,
			},
		},
		{
			name: "x16_live_or_branch_not_coalesced",
			in: []string{
				"    sub x26, x26, #8",
				"    str x1, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x2, [x28, x26]",
				"    b L_next",
				"    mov x16, x0",
			},
			want: []string{
				"    sub x26, x26, #8",
				"    str x1, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x2, [x28, x26]",
				"    b L_next",
				"    mov x16, x0",
			},
		},
		{
			name: "label_and_intermediate_x26_access_cut_streak",
			in: []string{
				"    sub x26, x26, #8",
				"    str x1, [x28, x26]",
				"    ldr x5, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x2, [x28, x26]",
				"L_mid:",
				"    sub x26, x26, #8",
				"    str x3, [x28, x26]",
				killX16,
			},
			want: []string{
				"    sub x26, x26, #8",
				"    str x1, [x28, x26]",
				"    ldr x5, [x28, x26]",
				"    sub x26, x26, #8",
				"    str x2, [x28, x26]",
				"L_mid:",
				"    sub x26, x26, #8",
				"    str x3, [x28, x26]",
				killX16,
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := coalesceX26StackBlock(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(tc.want, "\n"))
			}
		})
	}
}

func TestCoalesceX26StackOffsetBound(t *testing.T) {
	var regs []string
	for i := 0; i < 65; i++ {
		regs = append(regs, "x1")
	}
	in := append(syntheticPush(regs...), "    mov x16, x0")
	got := coalesceX26StackBlock(in)

	// First streak capped at 63 (offset <= 496), remaining 2 coalesced separately.
	if got[0] != "    sub x26, x26, #504" {
		t.Fatalf("expected first streak sub #504 (63*8), got %q", got[0])
	}
	found496 := false
	for _, line := range got {
		if strings.Contains(line, "#496]") {
			found496 = true
		}
		if strings.Contains(line, "#504]") || strings.Contains(line, "#512]") {
			t.Fatalf("offset exceeded 496: %q", line)
		}
	}
	if !found496 {
		t.Fatalf("expected max offset #496 in coalesced output")
	}
}

func TestCoalesceX26StackDefaultOff(t *testing.T) {
	e := &AsmEmitter{}
	if e.coalesceX26Stack {
		t.Fatalf("expected coalesceX26Stack default false")
	}
	e.SetCoalesceX26Stack(true)
	if !e.coalesceX26Stack {
		t.Fatalf("expected SetCoalesceX26Stack(true) to enable pass")
	}
}
