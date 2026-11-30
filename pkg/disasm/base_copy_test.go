package disasm

import (
	"golang.org/x/arch/x86/x86asm"
	"testing"
)

func TestTableBaseCopiedAfterLoad(t *testing.T) {
	for _, tc := range []struct {
		name string
		copy []byte
		want bool
	}{
		{"mov64", []byte{0x48, 0x89, 0xd0}, true}, {"mov64_alt", []byte{0x48, 0x8b, 0xc2}, true},
		{"mov32", []byte{0x89, 0xd0}, false}, {"arithmetic", []byte{0x48, 0x83, 0xc0, 2}, false},
		{"unproven_source", []byte{0x48, 0x89, 0xf0}, false},
		{"destroyed_table", []byte{0x48, 0x31, 0xd2, 0x48, 0x89, 0xd0}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			code := []byte{0x48, 0x8d, 0x15, 0xf9, 3, 0, 0, 0x48, 0x83, 0xfb, 5, 0x77, 0x40, 0x48, 0x63, 0x3c, 0x9a}
			code = append(code, tc.copy...)
			code = append(code, 0x48, 0x01, 0xc7, 0xff, 0xe7)
			w := []Instruction{}
			for pc := 0; pc < len(code); {
				in, e := x86asm.Decode(code[pc:], 64)
				if e != nil {
					t.Fatal(e)
				}
				w = append(w, Instruction{Address: uint64(pc), Inst: in})
				pc += in.Len
			}
			sw, ok := matchJumpTable(w, nil, nil, nil, 0)
			if ok != tc.want {
				t.Fatal(ok, sw)
			}
			if ok && (sw.TableAddr != 0x400 || sw.BaseAddr != 0x400 || sw.Count != 6) {
				t.Fatal(sw)
			}
		})
	}
}
