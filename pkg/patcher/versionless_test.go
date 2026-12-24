package patcher

import (
	"os"
	"path/filepath"
	"testing"
)

// Every gate must carry complete semantic identity (declaring type +
// signature) so matching never depends on a build's IL bytes, tokens or
// branch offsets. The single offset gate (GeoGated) keeps a masked
// prefix with all token bytes wildcarded.
func TestAllGatesIdentityComplete(t *testing.T) {
	total := 0
	for _, tgt := range patchTargets() {
		for _, gp := range tgt.Patches {
			total++
			if gp.DeclaringType == "" || len(gp.Signature) == 0 {
				t.Errorf("%s: %s lacks declaring type/signature identity", tgt.FileName, gp.Name)
			}
			if gp.Offset == 0 && !identityComplete(gp) {
				t.Errorf("%s: %s not identity-complete", tgt.FileName, gp.Name)
			}
		}
	}
	if total != 58 {
		t.Fatalf("gate total = %d, want 58", total)
	}
}

func TestNormalizeSignatureIgnoresCodedTokenShift(t *testing.T) {
	a := []byte{0x20, 0x00, 0x15, 0x11, 0x80, 0xc1, 0x01, 0x02}
	b := []byte{0x20, 0x00, 0x15, 0x11, 0x80, 0xd9, 0x01, 0x02}
	if string(normalizeSignature(a)) != string(normalizeSignature(b)) {
		t.Fatal("coded token shift must not change signature identity")
	}
	c := []byte{0x20, 0x00, 0x02}
	if string(normalizeSignature(a)) == string(normalizeSignature(c)) {
		t.Fatal("nullable bool and bool signatures must stay distinct")
	}
}

// MUSE_REA_DLL_DIR: a real DLL set (any version). Analyze must account
// for every gate with none missing/ambiguous, patching a copy must
// reach all-patched, and re-analyzing must read patched (not unpatched).
func TestVersionlessOnRealDllCopy(t *testing.T) {
	dir := os.Getenv("MUSE_REA_DLL_DIR")
	if dir == "" {
		t.Skip("MUSE_REA_DLL_DIR not set")
	}
	for _, tgt := range patchTargets() {
		raw, err := os.ReadFile(filepath.Join(dir, tgt.FileName))
		if err != nil {
			t.Fatal(err)
		}
		rep, err := AnalyzeAssemblyBytes(raw, tgt.Patches)
		if err != nil {
			t.Fatal(err)
		}
		if rep.Missing > 0 || rep.Ambiguous > 0 {
			for _, r := range rep.Results {
				if r.State == GateMissing || r.State == GateAmbiguous {
					t.Errorf("%s %s: %s %s", tgt.FileName, r.Name, r.State, r.Detail)
				}
			}
			t.Fatalf("%s: missing=%d ambiguous=%d", tgt.FileName, rep.Missing, rep.Ambiguous)
		}
		if rep.Patched > 0 {
			// Legacy/partly patched set: repair goes through Restore
			// first (EnsurePatchedDir), never direct patch over a
			// shrunken wrong body.
			continue
		}
		patched, _, err := PatchAssemblyBytesStrict(raw, tgt.Patches)
		if err != nil {
			t.Fatal(err)
		}
		rep2, err := AnalyzeAssemblyBytes(patched, tgt.Patches)
		if err != nil {
			t.Fatal(err)
		}
		if rep2.Patched != rep2.Total() {
			t.Fatalf("%s: after patch %d/%d patched", tgt.FileName, rep2.Patched, rep2.Total())
		}
	}
}
