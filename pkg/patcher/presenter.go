package patcher

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// Region-refusal presenters are deliberately NOT patched.
//
// Muse.Auth.NativeAuthFlowModel.PresentPlatformRegionRefusal and
// OpenWebFromPlatformRegionRefusal (both void, signature 200001) show
// the "platform region not supported" refusal and its open-web action;
// get_IsRegionRefusalShown (bool, 200002) reports it. Earlier gate
// sets replaced the presenters with a bare `ret` and the getter with
// `ldc.i4.0; ret` (verified by REA on the patched 6.36 DLL: both
// presenters il_size=1, opcode ret only). That turned a server region
// refusal into a hidden dead end: no dialog, no explanation, a blank
// Muse. A refusal the user can see is honest; a suppressed one is
// not. The presenter patches were removed from the catalog, so a
// fresh patch leaves the real presenter in place.
//
// Installs patched by an older set still carry the suppressed
// presenter until Restore+Patch. CheckRegionRefusalPresenter detects
// that legacy state so the verdict can name it exactly instead of
// reading green over a hidden dead end.

// PresenterState is the region-refusal presenter state in an Auth DLL.
type PresenterState string

const (
	// PresenterPresent: presenter methods found, none suppressed.
	PresenterPresent PresenterState = "present"
	// PresenterSuppressed: at least one presenter/getter carries the
	// legacy no-op body. Restore, then Patch, to bring it back.
	PresenterSuppressed PresenterState = "suppressed"
	// PresenterUnknown: methods not found (renamed/removed in this
	// build) or the assembly could not be read/parsed.
	PresenterUnknown PresenterState = "unknown"
)

// PresenterReport is the presenter check outcome.
type PresenterReport struct {
	State      PresenterState
	Suppressed []string // method names carrying the no-op body
	Detail     string
}

var regionPresenterMethods = []struct {
	name       string
	signature  []byte
	suppressed []byte // exact legacy no-op IL
}{
	{"PresentPlatformRegionRefusal", []byte{0x20, 0x00, 0x01}, []byte{0x2a}},
	{"OpenWebFromPlatformRegionRefusal", []byte{0x20, 0x00, 0x01}, []byte{0x2a}},
	{"get_IsRegionRefusalShown", []byte{0x20, 0x00, 0x02}, []byte{0x16, 0x2a}},
}

const regionPresenterType = "Muse.Auth.NativeAuthFlowModel"

// CheckRegionRefusalPresenterBytes inspects Muse.Auth.dll bytes
// read-only. Identity is declaring type + name + #Blob signature,
// the same version-independent identity Analyze uses.
func CheckRegionRefusalPresenterBytes(raw []byte) PresenterReport {
	meta, err := parseAssemblyMeta(raw)
	if err != nil {
		return PresenterReport{State: PresenterUnknown, Detail: fmt.Sprintf("cannot parse Muse.Auth.dll: %v", err)}
	}
	found := 0
	var suppressed []string
	for _, want := range regionPresenterMethods {
		for _, md := range meta.methods {
			if md.DeclaringType != regionPresenterType || md.Name != want.name ||
				!bytes.Equal(md.Signature, want.signature) || md.ILLength == 0 {
				continue
			}
			found++
			il := raw[md.ILOffset : md.ILOffset+md.ILLength]
			if bytes.Equal(il, want.suppressed) {
				suppressed = append(suppressed, want.name)
			}
			break
		}
	}
	switch {
	case len(suppressed) > 0:
		return PresenterReport{
			State:      PresenterSuppressed,
			Suppressed: suppressed,
			Detail: fmt.Sprintf("region-refusal presenter suppressed by a legacy patch (%s): "+
				"if the server refuses this region Muse will show nothing instead of the refusal. "+
				"AutoFix repairs this automatically (restore+patch in one click)",
				strings.Join(suppressed, ", ")),
		}
	case found == len(regionPresenterMethods):
		return PresenterReport{State: PresenterPresent, Detail: "region-refusal presenter intact: a server region refusal will be shown, not hidden"}
	default:
		return PresenterReport{State: PresenterUnknown, Detail: fmt.Sprintf("region-refusal presenter methods found %d/%d in %s; state unknown", found, len(regionPresenterMethods), regionPresenterType)}
	}
}

// CheckRegionRefusalPresenterDir checks Muse.Auth.dll in an install dir.
func CheckRegionRefusalPresenterDir(dir string) PresenterReport {
	data, err := os.ReadFile(filepath.Join(dir, "Muse.Auth.dll"))
	if err != nil {
		return PresenterReport{State: PresenterUnknown, Detail: fmt.Sprintf("cannot read Muse.Auth.dll: %v", err)}
	}
	return CheckRegionRefusalPresenterBytes(data)
}
