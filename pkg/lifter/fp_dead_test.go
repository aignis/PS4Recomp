package lifter

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"golang.org/x/arch/x86/x86asm"
	"os"
	"ps4-recomp/pkg/disasm"
	"strings"
	"testing"
)

func fpFixture(t *testing.T, raw string) *disasm.Function {
	t.Helper()
	bytes, err := hex.DecodeString(raw)
	if err != nil {
		t.Fatal(err)
	}
	fn := &disasm.Function{EntryAddr: 0x1000, Blocks: map[uint64]*disasm.BasicBlock{}}
	for pc, pos := uint64(0x1000), 0; pos < len(bytes); {
		in, e := x86asm.Decode(bytes[pos:], 64)
		if e != nil {
			t.Fatal(e)
		}
		fn.Blocks[pc] = &disasm.BasicBlock{StartAddr: pc, EndAddr: pc + uint64(in.Len), Insts: []disasm.Instruction{{Address: pc, Inst: in}}}
		fn.BlockOrder = append(fn.BlockOrder, pc)
		pc += uint64(in.Len)
		pos += in.Len
	}
	disasm.AnalyzeParityLiveness(fn, nil)
	return fn
}

func TestFpDeadContract(t *testing.T) {
	for _, tc := range []struct {
		tail   string
		pf, af bool
	}{
		{"83c101", true, true}, {"740383c10183c101", true, true}, {"740383c1018b0783c101", false, false}, {"74fe83c101", false, false}, {"7a0383c10183c101", false, false}, {"85c99f83c101", true, false},
		{"0f9ac083c101", false, false}, {"9f83c101", false, false},
		{"9c5a83c101", false, false}, {"8b0783c101", false, false},
		{"010783c101", false, false}, {"0f2ec183c101", false, false},
		{"e80000000083c101", false, false}, {"c3", false, false},
	} {
		fn := fpFixture(t, "0f2ec1"+tc.tail+"c3")
		pf, af := fpCompareOverwrite(fn, 0x1003)
		if pf != tc.pf || af != tc.af {
			t.Fatalf("%s: %v %v", tc.tail, pf, af)
		}
	}
	// Independent gating, with a witness but arbitrary conservative annotations.
	fn := fpFixture(t, "0f2ec183c101c3")
	for m := 0; m < 4; m++ {
		l := NewArm64Lifter(nil)
		l.currentFn = fn
		l.parityDead = m&1 != 0
		l.auxiliaryDead = m&2 != 0
		s := strings.Join(l.fpCompareFlags(0x1003), "\n")
		if strings.Contains(s, "strb w2,") != (m&1 == 0) || strings.Contains(s, "strb wzr,") != (m&2 == 0) {
			t.Fatal(m, s)
		}
		if !strings.Contains(s, "axflag") || !strings.Contains(s, "bl _recomp_guest_context_v2") {
			t.Fatal(s)
		}
	}
}

// Produce actual emitted code, rather than a handwritten model of the patch.
func TestFpDeadBank(t *testing.T) {
	path := os.Getenv("T2371_CASES")
	if path == "" {
		t.Skip("explicit differential bank")
	}
	var rows []map[string]interface{}
	for _, producer := range []string{"0f2ec1", "0f2fc1", "660f2ec1", "660f2fc1", "c5f82ec1", "c5f82fc1", "c5f92ec1", "c5f92fc1", "0f2e07", "0f2f07", "660f2e07", "660f2f07", "c5f82e07", "c5f82f07", "c5f92e07", "c5f92f07"} {
		for _, tail := range []string{"83c101", "85c99f83c101", "0f9ac083c101", "9f83c101", "9c5e83c101", "0f4ad883c101", "0f4bd883c101", "8b0783c101", "010783c101", "740383c10183c101", "740383c1018b0783c101"} {
			raw := producer + tail + "9c5a"
			fn := fpFixture(t, raw+"c3")
			row := map[string]interface{}{"hex": raw, "double": strings.HasPrefix(producer, "66") || strings.HasPrefix(producer, "c5f9"), "name": producer + "-" + tail}
			for _, mode := range []string{"off", "on"} {
				l := NewArm64Lifter(nil)
				var lines []string
				for n, pc := range fn.BlockOrder[:len(fn.BlockOrder)-1] {
					in := fn.Blocks[pc].Insts[0]
					if mode == "off" || n != 0 {
						in.ParityDead = false
						in.AuxiliaryDead = false
					}
					l.ResetFlags()
					lines = append(lines, fmt.Sprintf("L_fn_0x1000_loc_0x%x:", pc))
					code, e := l.LiftInstructionToBuf(in, pc+uint64(in.Inst.Len), fn, nil)
					if e != nil {
						t.Fatal(e)
					}
					lines = append(lines, code...)
					lines = append(lines, l.EndBlock(in)...)
				}
				row[mode] = strings.Join(lines, "\n") + "\n"
			}
			rows = append(rows, row)
		}
	}
	b, e := json.MarshalIndent(rows, "", "  ")
	if e != nil {
		t.Fatal(e)
	}
	if e = os.WriteFile(path, b, 0644); e != nil {
		t.Fatal(e)
	}
}
