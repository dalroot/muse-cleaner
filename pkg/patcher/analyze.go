package patcher

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"strings"
)

// GateState is the honest per-gate state from Analyze.
type GateState string

const (
	GatePatched   GateState = "patched"
	GateUnpatched GateState = "unpatched"
	GateMissing   GateState = "missing"
	GateAmbiguous GateState = "ambiguous"
)

// GateResult is one gate's analyzed/applied outcome.
type GateResult struct {
	Name          string
	MethodName    string
	DeclaringType string
	Token         uint32
	State         GateState
	Detail        string
}

// AssemblyReport is the honest count: every gate accounted for exactly once.
type AssemblyReport struct {
	Results   []GateResult
	Patched   int
	Unpatched int
	Missing   int
	Ambiguous int
}

func (r *AssemblyReport) Total() int { return len(r.Results) }

// replacementIL resolves the concrete IL for a patch in this assembly,
// substituting the dynamic Nullable<bool> ctor token when required.
func replacementIL(meta *assemblyMeta, gp GatePatch) ([]byte, error) {
	if !gp.NullableBool {
		return gp.ReplacementIL, nil
	}
	if len(gp.ReplacementIL) != 1 {
		return nil, fmt.Errorf("gate %s: NullableBool replacement must be the single value byte", gp.Name)
	}
	if meta.nullableToken == 0 {
		return nil, fmt.Errorf("gate %s: Nullable<bool> ctor MemberRef not found in assembly", gp.Name)
	}
	out := []byte{gp.ReplacementIL[0], 0x73, 0, 0, 0, 0, 0x2a}
	binary.LittleEndian.PutUint32(out[2:6], meta.nullableToken)
	return out, nil
}

// normalizeSignature replaces coded type tokens (CLASS/VALUETYPE operands,
// whose compressed index shifts between builds) with a placeholder, so
// signature identity is semantic and version-independent: calling
// convention, arity, return and parameter element types must match, the
// exact metadata row of a referenced type must not.
func normalizeSignature(sig []byte) []byte {
	var out []byte
	for i := 0; i < len(sig); i++ {
		out = append(out, sig[i])
		if sig[i] == 0x11 || sig[i] == 0x12 { // CLASS / VALUETYPE + coded index
			// Skip one compressed unsigned integer.
			if i+1 < len(sig) {
				switch {
				case sig[i+1]&0x80 == 0:
					i++
				case sig[i+1]&0xc0 == 0x80:
					i += 2
				default:
					i += 4
				}
			}
			out = append(out, 0xff)
		}
	}
	return out
}

func identityMatches(gp GatePatch, md methodDef) bool {
	if md.Name != gp.MethodName {
		return false
	}
	if gp.DeclaringType != "" {
		// A trailing * is a prefix match for compiler-generated nested
		// types whose numbering shifts between builds (<>c,
		// <>c__DisplayClass731_0, ...).
		if strings.HasSuffix(gp.DeclaringType, "*") {
			if !strings.HasPrefix(md.DeclaringType, strings.TrimSuffix(gp.DeclaringType, "*")) {
				return false
			}
		} else if md.DeclaringType != gp.DeclaringType {
			return false
		}
	}
	if len(gp.Signature) > 0 && !bytes.Equal(normalizeSignature(md.Signature), normalizeSignature(gp.Signature)) {
		return false
	}
	return true
}

// identityComplete: declaring type + signature + method name uniquely
// identify a MethodDef in any build (overloads differ by signature).
// For whole-body replacements the original IL prefix is then evidence,
// not a gate: body bytes, tokens and branch offsets legitimately change
// between versions and must not make a known gate "missing".
func identityComplete(gp GatePatch) bool {
	return gp.DeclaringType != "" && len(gp.Signature) > 0 && gp.Offset == 0
}

// analyzeAssembly assigns each gate to exactly one method definition using a
// consumption ledger: a method can satisfy at most one gate, a gate at most
// one method. Ambiguity is reported, never silently first-match-wins.
func analyzeAssembly(raw []byte, patches []GatePatch) (*assemblyMeta, *AssemblyReport, map[int]int, error) {
	meta, err := parseAssemblyMeta(raw)
	if err != nil {
		return nil, nil, nil, err
	}
	// candidates[patchIdx] = method indices matching identity+original IL
	// already[patchIdx] = method indices matching identity+patched IL
	candidates := make([][]int, len(patches))
	already := make([][]int, len(patches))
	for pi, gp := range patches {
		repl, err := replacementIL(meta, gp)
		if err != nil {
			return nil, nil, nil, err
		}
		for mi, md := range meta.methods {
			if md.ILLength == 0 || !identityMatches(gp, md) {
				continue
			}
			// Already patched first: replacement present at Offset and,
			// for whole-body replacements, IL length equals replacement
			// length. Checked before the unpatched candidate so an
			// identity-complete gate never reads its own patch as the
			// original body.
			if gp.Offset+len(repl) <= md.ILLength &&
				bytes.Equal(raw[md.ILOffset+gp.Offset:md.ILOffset+gp.Offset+len(repl)], repl) &&
				(gp.Offset > 0 || md.ILLength == len(repl)) {
				already[pi] = append(already[pi], mi)
				continue
			}
			if identityComplete(gp) ||
				(bytesMatchMaskedAt(raw, md.ILOffset, md.ILLength, 0, gp.ExpectedPrefix, gp.ExpectedMask) &&
					bytesMatchAt(raw, md.ILOffset, md.ILLength, gp.Offset, gp.ExpectedAtOffset)) {
				candidates[pi] = append(candidates[pi], mi)
			}
		}
	}

	// Unified ledger over unpatched + already-patched options: a method
	// definition satisfies at most one gate in either state.
	type option struct {
		method  int
		patched bool
	}
	options := make([][]option, len(patches))
	for pi := range patches {
		for _, mi := range candidates[pi] {
			options[pi] = append(options[pi], option{mi, false})
		}
		for _, mi := range already[pi] {
			options[pi] = append(options[pi], option{mi, true})
		}
	}
	// Maximum bipartite matching gate->definition. Identical-identity
	// gates are interchangeable; identity (declaring type + signature)
	// is what prevents bool/nullable cross-assignment.
	assign := map[int]int{}
	assignPatched := map[int]int{}
	matchOf := map[int]int{} // methodIdx -> patchIdx
	var tryAssign func(pi int, seen map[int]bool) bool
	tryAssign = func(pi int, seen map[int]bool) bool {
		for _, o := range options[pi] {
			if seen[o.method] {
				continue
			}
			seen[o.method] = true
			if other, taken := matchOf[o.method]; !taken || tryAssign(other, seen) {
				matchOf[o.method] = pi
				delete(assign, pi)
				delete(assignPatched, pi)
				if o.patched {
					assignPatched[pi] = o.method
				} else {
					assign[pi] = o.method
				}
				return true
			}
		}
		return false
	}
	for pi := range patches {
		tryAssign(pi, map[int]bool{})
	}

	rep := &AssemblyReport{}
	for pi, gp := range patches {
		res := GateResult{Name: gp.Name, MethodName: gp.MethodName, DeclaringType: gp.DeclaringType}
		if mi, ok := assign[pi]; ok {
			res.State = GateUnpatched
			res.Token = meta.methods[mi].Token
			res.DeclaringType = meta.methods[mi].DeclaringType
			rep.Unpatched++
		} else if mi, ok := assignPatched[pi]; ok {
			res.State = GatePatched
			res.Token = meta.methods[mi].Token
			res.DeclaringType = meta.methods[mi].DeclaringType
			rep.Patched++
		} else if len(options[pi]) > 0 {
			res.State = GateAmbiguous
			res.Detail = fmt.Sprintf("%d candidate definitions, none uniquely assignable", len(options[pi]))
			rep.Ambiguous++
		} else {
			res.State = GateMissing
			res.Detail = "no definition matches identity+expected IL"
			rep.Missing++
		}
		rep.Results = append(rep.Results, res)
	}
	return meta, rep, assign, nil
}

// AnalyzeAssemblyBytes reports the honest per-gate state without modifying.
func AnalyzeAssemblyBytes(raw []byte, patches []GatePatch) (*AssemblyReport, error) {
	_, rep, _, err := analyzeAssembly(raw, patches)
	return rep, err
}

// PatchAssemblyBytesStrict patches only when every gate is accounted for:
// each gate unpatched (applied now) or already patched. Missing or
// ambiguous gates fail closed with the full report in the error.
func PatchAssemblyBytesStrict(raw []byte, patches []GatePatch) ([]byte, *AssemblyReport, error) {
	meta, rep, assign, err := analyzeAssembly(raw, patches)
	if err != nil {
		return nil, nil, err
	}
	if rep.Missing > 0 || rep.Ambiguous > 0 {
		var bad []string
		for _, r := range rep.Results {
			if r.State == GateMissing || r.State == GateAmbiguous {
				bad = append(bad, fmt.Sprintf("%s [%s: %s]", r.Name, r.State, r.Detail))
			}
		}
		return nil, rep, fmt.Errorf("fail-closed: %d/%d gates not uniquely matched: %s",
			rep.Missing+rep.Ambiguous, rep.Total(), strings.Join(bad, "; "))
	}
	out := make([]byte, len(raw))
	copy(out, raw)
	for pi, mi := range assign {
		gp := patches[pi]
		md := meta.methods[mi]
		repl, err := replacementIL(meta, gp)
		if err != nil {
			return nil, rep, err
		}
		if gp.Offset < 0 || gp.Offset+len(repl) > md.ILLength {
			return nil, rep, fmt.Errorf("gate %s: replacement exceeds method body", gp.Name)
		}
		copy(out[md.ILOffset+gp.Offset:], repl)
		if gp.Offset == 0 {
			if md.TinyHeader {
				if len(repl) > 63 {
					return nil, rep, fmt.Errorf("gate %s: replacement too large for tiny header", gp.Name)
				}
				out[md.HeaderOffset] = byte((len(repl) << 2) | 0x02)
			} else {
				out[md.HeaderOffset] &^= 0x08 // clear MoreSects
				binary.LittleEndian.PutUint32(out[md.HeaderOffset+4:md.HeaderOffset+8], uint32(len(repl)))
				for k := md.ILOffset + len(repl); k < md.ILOffset+md.ILLength; k++ {
					out[k] = 0x2a
				}
			}
		}
		rep.Results[pi].State = GatePatched
	}
	rep.Patched += rep.Unpatched
	rep.Unpatched = 0
	if len(assign) > 0 {
		// Clear ManagedNativeHeader so CoreCLR JITs patched IL, not R2R.
		for j := 64; j < 72; j++ {
			out[meta.cliOffset+j] = 0
		}
	}
	// Verify: re-analyze patched bytes; every gate must read patched.
	verify, err := AnalyzeAssemblyBytes(out, patches)
	if err != nil {
		return nil, rep, fmt.Errorf("post-patch analyze failed: %w", err)
	}
	if verify.Patched != verify.Total() {
		return nil, rep, fmt.Errorf("post-patch verification: %d/%d gates patched", verify.Patched, verify.Total())
	}
	return out, rep, nil
}
