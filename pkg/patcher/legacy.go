package patcher

import (
	"os"
	"path/filepath"
)

// Legacy invalid-IL gates (full-code-review 2026-12-24, P1-1). Two
// get_IsEligible gates returned an int32 where the signature returns a
// generic class wrapping Nullable<bool>, and KeepWebAgeCheckGated left
// an int on the stack of a void method. The IsEligible gates are out of
// the catalog (58 gates now; no evidence-backed valid construction of
// that return type exists) and KeepWebAgeCheckGated is a bare ret.
// Installs patched by the old set still carry the invalid bodies, so
// Ensure detects them here and repairs via restore+patch.
func legacyInvalidILGates() []GatePatch {
	return []GatePatch{
		{
			Name:           "legacy get_IsEligible #1 (invalid IL)",
			DeclaringType:  "Dependencies",
			Signature:      []byte{0x20, 0x00, 0x15, 0x12, 0x81, 0x79, 0x01, 0x15, 0x12, 0x80, 0xe1, 0x01, 0x02},
			MethodName:     "get_IsEligible",
			ExpectedPrefix: []byte{0x02, 0x7b, 0xec, 0x24, 0x00, 0x04, 0x2a},
			ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff},
			ReplacementIL:  []byte{0x17, 0x2a},
		},
		{
			Name:           "legacy get_IsEligible #2 (invalid IL)",
			DeclaringType:  "Dependencies",
			Signature:      []byte{0x20, 0x00, 0x15, 0x12, 0x81, 0x79, 0x01, 0x15, 0x12, 0x80, 0xe1, 0x01, 0x02},
			MethodName:     "get_IsEligible",
			ExpectedPrefix: []byte{0x02, 0x7b, 0x0f, 0x25, 0x00, 0x04, 0x2a},
			ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff},
			ReplacementIL:  []byte{0x17, 0x2a},
		},
		{
			Name:           "legacy KeepWebAgeCheckGated (invalid IL)",
			DeclaringType:  "Muse.Auth.ActivationFlowModel",
			Signature:      []byte{0x20, 0x01, 0x01, 0x02},
			MethodName:     "KeepWebAgeCheckGated",
			ExpectedPrefix: []byte{0x02, 0x7b, 0x3b, 0x01, 0x00, 0x04, 0x6f, 0x9f, 0x03, 0x00, 0x06},
			ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff},
			ReplacementIL:  []byte{0x16, 0x2a},
		},
	}
}

// hasLegacyInvalidIL reports whether Muse.Auth.dll still carries any
// old invalid-IL gate body.
func hasLegacyInvalidIL(dir string) bool {
	data, err := os.ReadFile(filepath.Join(dir, "Muse.Auth.dll"))
	if err != nil {
		return false
	}
	rep, err := AnalyzeAssemblyBytes(data, legacyInvalidILGates())
	if err != nil {
		return false
	}
	return rep.Patched > 0
}
