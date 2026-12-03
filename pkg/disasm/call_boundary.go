package disasm

import (
	"golang.org/x/arch/x86/x86asm"
	"sort"
)

// CallBoundaryProof is a site-specific external proof obligation, not an ABI
// assumption. Each fact covers the interval through the first defined flag
// overwrite, including nested calls and tail thunks visited by the solver.
// A witness must identify reproducible evidence; no production caller supplies
// such evidence today. Unknown facts preserve the CALL barrier.
type CallBoundaryProof struct {
	Witness                                               string
	ReturnStoreSafe, EntryHooksSafe, AsyncObservationSafe bool
	ContextIdentityStable, AllEntryPathsCovered           bool
	UnobservedPF, UnobservedAF                            bool
}

type CallBoundaryDecision struct {
	Site                                           uint64
	CandidatePF, CandidateAF, AppliedPF, AppliedAF bool
	Blockers                                       []string
}

func (p CallBoundaryProof) blockers() []string {
	var out []string
	if p.Witness == "" {
		out = append(out, "missing_site_witness")
	}
	if !p.ReturnStoreSafe {
		out = append(out, "return_address_store_fault")
	}
	if !p.EntryHooksSafe {
		out = append(out, "entry_instrumentation_observer")
	}
	if !p.AsyncObservationSafe {
		out = append(out, "asynchronous_flag_observer")
	}
	if !p.ContextIdentityStable {
		out = append(out, "guest_context_identity_unproved")
	}
	if !p.AllEntryPathsCovered {
		out = append(out, "transitive_entry_paths_unproved")
	}
	return out
}

// AnalyzeWitnessedDirectCallFlags refines the directed pilot using a separate
// proof for every CALL. It does not enable any decoder, emitter or replay path.
// Callee overwrite summaries alone cannot justify discarding a producer: the
// return-address store and external observers precede the killing instruction.
func AnalyzeWitnessedDirectCallFlags(functions map[uint64]*Function, proofs map[uint64]CallBoundaryProof) []CallBoundaryDecision {
	// This first pass computes candidate masks only. No code is emitted between
	// it and the gate below. A parent proof must cover all transitive entry paths;
	// proving a nested callee's register arithmetic is not an entry contract.
	AnalyzeDirectCallFlags(functions, DirectCallContract{EntryFaultsAndObserversExcluded: true})
	var decisions []CallBoundaryDecision
	for _, fn := range functions {
		if fn == nil {
			continue
		}
		for _, b := range fn.Blocks {
			for i := range b.Insts {
				in := &b.Insts[i]
				if in.Inst.Op != x86asm.CALL {
					continue
				}
				p := proofs[in.Address]
				reasons := p.blockers()
				d := CallBoundaryDecision{Site: in.Address, CandidatePF: in.callKills&flagPF != 0, CandidateAF: in.callKills&flagAF != 0, Blockers: reasons}
				if len(reasons) != 0 {
					in.callKills = 0
				} else {
					if !p.UnobservedPF {
						in.callKills &^= flagPF
					}
					if !p.UnobservedAF {
						in.callKills &^= flagAF
					}
				}
				if d.CandidatePF && !p.UnobservedPF {
					d.Blockers = append(d.Blockers, "incoming_pf_observable")
				}
				if d.CandidateAF && !p.UnobservedAF {
					d.Blockers = append(d.Blockers, "incoming_af_observable")
				}
				d.AppliedPF = in.callKills&flagPF != 0
				d.AppliedAF = in.callKills&flagAF != 0
				decisions = append(decisions, d)
			}
		}
	}
	for _, fn := range functions {
		AnalyzeParityLiveness(fn, func(pc uint64) bool { return functions[pc] != nil })
	}
	sort.Slice(decisions, func(i, j int) bool { return decisions[i].Site < decisions[j].Site })
	return decisions
}
