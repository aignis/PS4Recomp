package disasm

import "testing"

func bankBoundary() CallBoundaryProof {
	return CallBoundaryProof{Witness: "directed mapped bank only", ReturnStoreSafe: true, EntryHooksSafe: true, AsyncObservationSafe: true, ContextIdentityStable: true, AllEntryPathsCovered: true, UnobservedPF: true, UnobservedAF: true}
}
func TestCallBoundaryRejectsEachMissingObligation(t *testing.T) {
	for _, name := range []string{"witness", "store", "entry", "async", "context", "paths"} {
		t.Run(name, func(t *testing.T) {
			fs, p := callFixture(t, "83c001c3")
			e := bankBoundary()
			switch name {
			case "witness":
				e.Witness = ""
			case "store":
				e.ReturnStoreSafe = false
			case "entry":
				e.EntryHooksSafe = false
			case "async":
				e.AsyncObservationSafe = false
			case "context":
				e.ContextIdentityStable = false
			case "paths":
				e.AllEntryPathsCovered = false
			}
			ds := AnalyzeWitnessedDirectCallFlags(fs, map[uint64]CallBoundaryProof{0x1002: e})
			if len(ds) != 1 || !ds[0].CandidatePF || !ds[0].CandidateAF || ds[0].AppliedPF || ds[0].AppliedAF || len(ds[0].Blockers) != 1 || p.ParityDead || p.AuxiliaryDead {
				t.Fatalf("lost conservative gate: %+v", ds)
			}
		})
	}
}
func TestCallBoundaryDefaultPerSiteAndPerFlag(t *testing.T) {
	fs, p := callFixture(t, "83c001c3")
	ds := AnalyzeWitnessedDirectCallFlags(fs, nil)
	if ds[0].AppliedPF || ds[0].AppliedAF || p.ParityDead || p.AuxiliaryDead {
		t.Fatal("default barrier lost")
	}
	e := bankBoundary()
	e.UnobservedAF = false
	ds = AnalyzeWitnessedDirectCallFlags(fs, map[uint64]CallBoundaryProof{0x1002: e})
	if !ds[0].AppliedPF || ds[0].AppliedAF || !p.ParityDead || p.AuxiliaryDead {
		t.Fatal("PF proof leaked into AF")
	}
	ds = AnalyzeWitnessedDirectCallFlags(fs, nil)
	if ds[0].AppliedPF || ds[0].AppliedAF || p.ParityDead || p.AuxiliaryDead {
		t.Fatal("previous proof leaked")
	}
}
func TestCallBoundaryPreservesReturnedAndObservedFlags(t *testing.T) {
	for _, body := range []string{"c3", "89c3c3", "9fc3", "9cc3", "7a0383c001c3", "8b0783c001c3", "ffe0", "0f05c3"} {
		fs, p := callFixture(t, body)
		ds := AnalyzeWitnessedDirectCallFlags(fs, map[uint64]CallBoundaryProof{0x1002: bankBoundary()})
		if ds[0].AppliedPF || ds[0].AppliedAF || p.ParityDead || p.AuxiliaryDead {
			t.Fatalf("unsafe output/observer body %s", body)
		}
	}
}
