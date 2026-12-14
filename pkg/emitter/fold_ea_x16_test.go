package emitter

import (
	"reflect"
	"testing"
)

func TestFoldEaX16Patterns(t *testing.T) {
	tests := []struct {
		name string
		in   []string
		want []string
	}{
		{
			name: "pattern1_mov_add",
			in: []string{
				"    mov x16, x24",
				"    add x16, x16, #8",
				"    ldr w17, [x28, x16]",
			},
			want: []string{
				"    add x16, x24, #8",
				"    ldr w17, [x28, x16]",
			},
		},
		{
			name: "pattern1_and_pattern2_cascade",
			in: []string{
				"    mov x16, x24",
				"    sub x16, x16, #16",
				"    mov x15, x16",
				"    mov x16, x0",
			},
			want: []string{
				"    sub x15, x24, #16",
				"    mov x16, x0",
			},
		},
		{
			name: "pattern2_not_folded_when_x16_live",
			in: []string{
				"    add x16, x24, #8",
				"    mov x15, x16",
				"    ldr w0, [x28, x16]",
			},
			want: []string{
				"    add x16, x24, #8",
				"    mov x15, x16",
				"    ldr w0, [x28, x16]",
			},
		},
		{
			name: "pattern3_simple_load_folded",
			in: []string{
				"    mov x16, x20",
				"    ldr w17, [x28, x16]",
				"    mov x16, x19",
			},
			want: []string{
				"    ldr w17, [x28, x20]",
				"    mov x16, x19",
			},
		},
		{
			name: "pattern3_rmw_live_x16_not_folded",
			in: []string{
				"    mov x16, x20",
				"    ldr w17, [x28, x16]",
				"    add w17, w17, #1",
				"    str w17, [x28, x16]",
				"    mov x16, x19",
			},
			want: []string{
				"    mov x16, x20",
				"    ldr w17, [x28, x16]",
				"    add w17, w17, #1",
				"    str w17, [x28, x16]",
				"    mov x16, x19",
			},
		},
		{
			name: "sp_and_xzr_never_folded",
			in: []string{
				"    mov x16, sp",
				"    add x16, x16, #8",
				"    mov x16, xzr",
				"    ldr w0, [x28, x16]",
				"    add x16, x1, #8",
				"    mov sp, x16",
				"    mov x16, x0",
			},
			want: []string{
				"    mov x16, sp",
				"    add x16, x16, #8",
				"    mov x16, xzr",
				"    ldr w0, [x28, x16]",
				"    add x16, x1, #8",
				"    mov sp, x16",
				"    mov x16, x0",
			},
		},
		{
			name: "branch_or_label_stops_liveness",
			in: []string{
				"    mov x16, x20",
				"    ldr w17, [x28, x16]",
				"    b L_fn_0x1_loc_0x2",
				"    mov x16, x19",
			},
			want: []string{
				"    mov x16, x20",
				"    ldr w17, [x28, x16]",
				"    b L_fn_0x1_loc_0x2",
				"    mov x16, x19",
			},
		},
		{
			name: "str_x16_value_not_folded",
			in: []string{
				"    mov x16, x20",
				"    str x16, [x28, x16]",
				"    mov x16, x19",
			},
			want: []string{
				"    mov x16, x20",
				"    str x16, [x28, x16]",
				"    mov x16, x19",
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			got := foldEaX16Block(tc.in)
			if !reflect.DeepEqual(got, tc.want) {
				t.Fatalf("got:\n%v\nwant:\n%v", got, tc.want)
			}
		})
	}
}
