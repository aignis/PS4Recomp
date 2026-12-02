package disasm

import "testing"

func TestParityLiveness(t *testing.T) {
	tests := []struct {
		name   string
		blocks []testBlock
		tables map[string][]string
		dead   bool
	}{
		{"overwritten", []testBlock{{"a", []string{"01d8", "31c0", "c3"}}}, nil, true},
		{"setp", []testBlock{{"a", []string{"01d8", "0f9ac0", "31c0", "c3"}}}, nil, false},
		{"lahf", []testBlock{{"a", []string{"01d8", "9f", "31c0", "c3"}}}, nil, false},
		{"pushfq", []testBlock{{"a", []string{"01d8", "9c", "31c0", "c3"}}}, nil, false},
		{"unknown_jump", []testBlock{{"a", []string{"01d8", "ffe0"}}}, nil, false},
		{"external_tail", []testBlock{{"a", []string{"01d8", "jmp:out"}}}, nil, false},
		{"call", []testBlock{{"a", []string{"01d8", "call:out", "31c0", "c3"}}}, nil, false},
		{"return", []testBlock{{"a", []string{"01d8", "c3"}}}, nil, false},
		{"rotate_preserves", []testBlock{{"a", []string{"01d8", "d1c0", "0f9ac0", "c3"}}}, nil, false},
		{"shift_variable", []testBlock{{"a", []string{"01d8", "d3e0", "0f9ac0", "c3"}}}, nil, false},
		{"shift_zero", []testBlock{{"a", []string{"01d8", "c1e000", "0f9ac0", "c3"}}}, nil, false},
		{"shift_nonzero", []testBlock{{"a", []string{"01d8", "c1e001", "0f9ac0", "c3"}}}, nil, true},
		{"rep_zero_possible", []testBlock{{"a", []string{"01d8", "f3a6", "0f9ac0", "c3"}}}, nil, false},
		{"cross_block", []testBlock{{"a", []string{"01d8", "jmp:b"}}, {"b", []string{"0f9ac0", "c3"}}}, nil, false},
		{"loop_reader", []testBlock{{"a", []string{"01d8", "jmp:b"}}, {"b", []string{"0f9ac0", "jcc:JNE:b"}}, {"c", []string{"c3"}}}, nil, false},
		{"table_reader", []testBlock{{"a", []string{"01d8", "ffe0"}}, {"b", []string{"0f9ac0", "c3"}}}, map[string][]string{"a": {"b"}}, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn, addrs := buildFunction(t, tt.blocks, tt.tables)
			analyzeCarryOverflowLiveness(fn, testIsFunc)
			if got := fn.Blocks[addrs["a"]].Insts[0].ParityDead; got != tt.dead {
				t.Fatalf("ParityDead=%v, want %v", got, tt.dead)
			}
		})
	}
}
