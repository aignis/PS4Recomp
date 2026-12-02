package disasm

import "testing"

func TestAuxiliaryLiveness(t *testing.T) {
	tests := []struct {
		name   string
		blocks []testBlock
		tables map[string][]string
		dead   bool
	}{
		{"overwrite", []testBlock{{"a", []string{"01d8", "83c001", "c3"}}}, nil, true},
		{"lahf", []testBlock{{"a", []string{"01d8", "9f", "83c001", "c3"}}}, nil, false},
		{"pushfq", []testBlock{{"a", []string{"01d8", "9c", "83c001", "c3"}}}, nil, false},
		{"call", []testBlock{{"a", []string{"01d8", "call:out", "83c001", "c3"}}}, nil, false},
		{"return", []testBlock{{"a", []string{"01d8", "c3"}}}, nil, false},
		{"unknown", []testBlock{{"a", []string{"01d8", "0f05", "83c001", "c3"}}}, nil, false},
		{"logical_undefined", []testBlock{{"a", []string{"01d8", "31c0", "9f", "c3"}}}, nil, false},
		{"shift_undefined", []testBlock{{"a", []string{"01d8", "d1e0", "9f", "c3"}}}, nil, false},
		{"rep_zero", []testBlock{{"a", []string{"01d8", "f3a6", "9f", "c3"}}}, nil, false},
		{"cross_overwrite", []testBlock{{"a", []string{"01d8", "jmp:b"}}, {"b", []string{"83c001", "c3"}}}, nil, true},
		{"loop_reader", []testBlock{{"a", []string{"01d8", "jmp:b"}}, {"b", []string{"9f", "jcc:JNE:b"}}, {"c", []string{"c3"}}}, nil, false},
		{"table_local", []testBlock{{"a", []string{"01d8", "ffe0"}}, {"b", []string{"83c001", "c3"}}}, map[string][]string{"a": {"b"}}, true},
		{"table_mixed", []testBlock{{"a", []string{"01d8", "ffe0"}}, {"b", []string{"83c001", "c3"}}}, map[string][]string{"a": {"b", "out"}}, false},
		{"external", []testBlock{{"a", []string{"01d8", "jmp:out"}}}, nil, false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			fn, a := buildFunction(t, tt.blocks, tt.tables)
			AnalyzeParityLiveness(fn, testIsFunc)
			if got := fn.Blocks[a["a"]].Insts[0].AuxiliaryDead; got != tt.dead {
				t.Fatalf("AF dead=%v want %v", got, tt.dead)
			}
		})
	}
}
