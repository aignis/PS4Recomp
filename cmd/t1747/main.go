package main

import (
	"encoding/hex"
	"encoding/json"
	"golang.org/x/arch/x86/x86asm"
	"os"
	"ps4-recomp/pkg/disasm"
	"ps4-recomp/pkg/lifter"
)

type Case struct {
	Name               string
	Code               string
	Control, Candidate []string
}

func main() {
	cases := []Case{}
	for _, op := range []string{"0fb647", "0fb747", "8b47", "488b47", "480fbe47", "8947", "488947"} {
		for offset := 0; offset < 16; offset++ {
			raw, _ := hex.DecodeString(op)
			raw = append(raw, byte(offset))
			cases = append(cases, generate(hex.EncodeToString(raw)))
		}
	}
	cases = append(cases, generate("8b442408"))
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	if e := enc.Encode(cases); e != nil {
		panic(e)
	}
}
func generate(code string) Case {
	raw, e := hex.DecodeString(code)
	if e != nil {
		panic(e)
	}
	inst, e := x86asm.Decode(raw, 64)
	if e != nil {
		panic(e)
	}
	c := Case{Name: inst.String(), Code: code}
	for _, on := range []bool{false, true} {
		l := lifter.NewArm64Lifter(nil)
		l.SetTSO(on)
		lines, e := l.LiftInstructionToBuf(disasm.Instruction{Address: 0x1000, Inst: inst}, 0x1000+uint64(inst.Len), nil, nil)
		if e != nil {
			panic(e)
		}
		if on {
			c.Candidate = lines
		} else {
			c.Control = lines
		}
	}
	return c
}
