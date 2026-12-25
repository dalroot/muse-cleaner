package patcher

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// NOTE: there is deliberately no supported-versions gate. Acceptance is
// decided by the four-state Analyze (gate.go): an unknown Muse version is
// patchable when every gate uniquely matches, and a known version is
// refused when any gate is missing/ambiguous. EvidenceVersions only
// records which builds have recorded evidence, for reporting.

// PatchSidecar records the provenance of a .musebak backup.
type PatchSidecar struct {
	File           string `json:"file"`
	SHA256         string `json:"sha256"`
	Size           int64  `json:"size"`
	PackageVersion string `json:"packageVersion"`
}

func sidecarPath(dllPath string) string { return dllPath + ".musebak.json" }

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// WriteSidecar stores backup provenance next to the .musebak file.
func WriteSidecar(dllPath string, original []byte, packageVersion string) error {
	sc := PatchSidecar{
		File:           filepath.Base(dllPath),
		SHA256:         sha256Hex(original),
		Size:           int64(len(original)),
		PackageVersion: packageVersion,
	}
	data, err := json.MarshalIndent(sc, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(sidecarPath(dllPath), data, 0o644)
}

// ReadSidecar loads backup provenance; ok=false when absent/unreadable.
func ReadSidecar(dllPath string) (PatchSidecar, bool) {
	data, err := os.ReadFile(sidecarPath(dllPath))
	if err != nil {
		return PatchSidecar{}, false
	}
	var sc PatchSidecar
	if err := json.Unmarshal(data, &sc); err != nil {
		return PatchSidecar{}, false
	}
	return sc, true
}

// GatePatch defines a named .NET IL method patch inside a PE/CLI assembly.
type GatePatch struct {
	Name       string
	MethodName string
	// DeclaringType, when set, must equal the MethodDef's declaring type
	// (full namespace.name). This separates bool/nullable getter pairs.
	DeclaringType string
	// Signature, when set, must equal the MethodDef #Blob signature exactly.
	Signature []byte
	// NullableBool: ReplacementIL holds the single value byte (0x16/0x17);
	// the Nullable<bool> ctor token is resolved dynamically per assembly.
	NullableBool bool
	// ExpectedPrefix optionally verifies the original IL bytes so overloaded/same-named methods are never touched.
	ExpectedPrefix []byte
	// ExpectedMask optionally masks ExpectedPrefix (0x00 = wildcard byte for shifted metadata tokens, 0xff = exact).
	ExpectedMask []byte
	// Offset optionally writes ReplacementIL at a non-zero byte offset inside the IL body instead of replacing from offset 0.
	Offset int
	// ExpectedAtOffset optionally verifies the original IL bytes at Offset before patching in-place.
	ExpectedAtOffset []byte
	// ReplacementIL replaces the start of the method IL body (or the slice at Offset when Offset > 0).
	ReplacementIL []byte
}

// PatchReport summarizes the patches applied to a target directory.
type PatchReport struct {
	TargetDir       string
	PackageVersion  string // recorded only; never gates acceptance
	EvidenceVersion bool   // recorded only; never gates acceptance
	FilesPatched    []string
	MethodsCount    int // total gates accounted for (honest count)
	AppliedCount    int // gates applied by this run
	AlreadyCount    int // gates already patched before this run
	Gates           []GateResult
	DryRun          bool
}

// DefaultAuthPatches target Muse.Auth.dll (Muse v6.27.0.0):
// decide, geo, geogated, isgeogated, cvmoffer, eligible, age, forceoffer.
var DefaultAuthPatches = []GatePatch{
	{
		Name:           "Disable CVM rollout mismatch in HatchVmLease.Decide (return false)",
		Signature:      []byte{0x00, 0x02, 0x15, 0x11, 0x80, 0xc1, 0x01, 0x02, 0x12, 0x84, 0x95, 0x15, 0x12, 0x81, 0x79, 0x01, 0x15, 0x11, 0x80, 0xc1, 0x01, 0x02},
		MethodName:     "Decide",
		DeclaringType:  "Muse.Auth.HatchVmLease",
		NullableBool:   true,
		ExpectedPrefix: []byte{0x02, 0x2c, 0x0a, 0x03, 0x2c, 0x07},
		ReplacementIL:  []byte{0x16},
	},
	{
		Name:           "Report not-geoblocked in get_IsInGeoblockedRegion #1 (return false)",
		Signature:      []byte{0x20, 0x00, 0x02},
		DeclaringType:  "Muse.Auth.OnboardingStatusesResponse",
		MethodName:     "get_IsInGeoblockedRegion",
		ExpectedPrefix: []byte{0x02, 0x7b, 0xc1, 0x01, 0x00, 0x04, 0x2a},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Report not-geoblocked in get_IsInGeoblockedRegion #2 (return false)",
		Signature:      []byte{0x20, 0x00, 0x02},
		DeclaringType:  "Muse.Auth.ActivationStatus",
		MethodName:     "get_IsInGeoblockedRegion",
		ExpectedPrefix: []byte{0x02, 0x7b, 0xe8, 0x01, 0x00, 0x04, 0x2a},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:             "Force non-geogated branch in GeoGated (keep object construction)",
		DeclaringType:    "Muse.Auth.ActivationFlowModel",
		Signature:        []byte{0x00, 0x01, 0x15, 0x12, 0x80, 0xcd, 0x02, 0x0e, 0x0e, 0x02},
		MethodName:       "GeoGated",
		ExpectedPrefix:   []byte{0x73, 0x71, 0x01, 0x00, 0x0a, 0x25, 0x72, 0x57, 0xf0, 0x00, 0x70},
		ExpectedMask:     []byte{0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00},
		Offset:           11,
		ExpectedAtOffset: []byte{0x02, 0x2d, 0x07},
		ReplacementIL:    []byte{0x16, 0x2d, 0x07},
	},
	{
		Name:           "Report not-geogated in get_IsGeoGated #1 (return false)",
		Signature:      []byte{0x20, 0x00, 0x02},
		DeclaringType:  "WaitlistJoin",
		MethodName:     "get_IsGeoGated",
		ExpectedPrefix: []byte{0x02, 0x7b, 0x24, 0x0f, 0x00, 0x04, 0x2a},
		ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Report not-geogated in get_IsGeoGated #2 (return false)",
		Signature:      []byte{0x20, 0x00, 0x02},
		DeclaringType:  "WaitlistJoined",
		MethodName:     "get_IsGeoGated",
		ExpectedPrefix: []byte{0x02, 0x7b, 0x26, 0x0f, 0x00, 0x04, 0x2a},
		ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Report not-geogated in get_IsGeoGated #3 (return false)",
		Signature:      []byte{0x20, 0x00, 0x02},
		DeclaringType:  "WaitlistLimited",
		MethodName:     "get_IsGeoGated",
		ExpectedPrefix: []byte{0x02, 0x7b, 0x28, 0x0f, 0x00, 0x04, 0x2a},
		ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Disable CVM offer enabled flag in get_ConfidentialVMOfferEnabled (return false)",
		DeclaringType:  "Muse.Auth.ActivationStatus",
		Signature:      []byte{0x20, 0x00, 0x02},
		MethodName:     "get_ConfidentialVMOfferEnabled",
		ExpectedPrefix: []byte{0x02, 0x7b, 0x09, 0x02, 0x00, 0x04, 0x2a},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Disable CVM offer in get_OffersConfidentialVM #1 (return false)",
		Signature:      []byte{0x20, 0x00, 0x02},
		DeclaringType:  "Muse.Auth.ActivationAPIConfiguration",
		MethodName:     "get_OffersConfidentialVM",
		ExpectedPrefix: []byte{0x02, 0x7b, 0xd7, 0x00, 0x00, 0x04, 0x2a},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Disable CVM offer in get_OffersConfidentialVM #2 (return false)",
		Signature:      []byte{0x20, 0x00, 0x02},
		DeclaringType:  "Muse.Auth.ActivationStatus",
		MethodName:     "get_OffersConfidentialVM",
		ExpectedPrefix: []byte{0x02, 0x28, 0xf2, 0x04, 0x00, 0x06, 0x2c, 0x3f},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Bypass age block in IsAgeBlocked (return false)",
		DeclaringType:  "Muse.Auth.ActivationRouter",
		Signature:      []byte{0x00, 0x01, 0x02, 0x12, 0x81, 0x44},
		MethodName:     "IsAgeBlocked",
		ExpectedPrefix: []byte{0x02, 0x6f, 0xf8, 0x04, 0x00, 0x06, 0x2d, 0x02, 0x16, 0x2a},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Disable forced offer in get_ForcesOffer (return false)",
		DeclaringType:  "Muse.Auth.PasskeyEnrollmentClient",
		Signature:      []byte{0x00, 0x00, 0x02},
		MethodName:     "get_ForcesOffer",
		ExpectedPrefix: []byte{0x7e, 0x5d, 0x0b, 0x00, 0x04, 0x2a},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
}

// DefaultRootPatches target Muse.Root.dll (Muse v6.27.0.0 - v6.36.100.0):
// novm, device.
var DefaultRootPatches = []GatePatch{
	{
		Name:           "Always allow in-place NoVm recheck in RechecksNoVmInPlace (return true)",
		DeclaringType:  "Muse.MainWindow",
		Signature:      []byte{0x20, 0x00, 0x02},
		MethodName:     "RechecksNoVmInPlace",
		ExpectedPrefix: []byte{0x02, 0x7b, 0x52, 0x02, 0x00, 0x04},
		ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x17, 0x2a},
	},
	{
		Name:           "Report device eligible in <IsDeviceEligibleAsync>b__8_0 (return true)",
		DeclaringType:  "<>c*",
		Signature:      []byte{0x20, 0x00, 0x02},
		MethodName:     "<IsDeviceEligibleAsync>b__8_0",
		ExpectedPrefix: []byte{0x12, 0x00, 0x28, 0x1b, 0x15, 0x00, 0x06, 0x2d, 0x05},
		ExpectedMask:   []byte{0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x17, 0x2a},
	},
}

// DefaultTelemetryAuthPatches disable outbound CAA auth event forwarding in Muse.Auth.dll.
var DefaultTelemetryAuthPatches = []GatePatch{
	{
		Name:           "Disable CAA auth event recording in CaaAuthEventForwarder.Record (ret)",
		Signature:      []byte{0x20, 0x01, 0x01, 0x12, 0x84, 0xd8},
		DeclaringType:  "Muse.Auth.CaaAuthEventForwarder",
		MethodName:     "Record",
		ExpectedPrefix: []byte{0x73, 0x3f, 0x2d, 0x00, 0x06, 0x0a, 0x06, 0x02, 0x7d, 0x26, 0x12, 0x00, 0x04},
		ReplacementIL:  []byte{0x2a},
	},
	{
		Name:           "Disable CAA auth event flushing in CaaAuthEventForwarder.Flush (ret)",
		Signature:      []byte{0x20, 0x01, 0x01, 0x02},
		DeclaringType:  "Muse.Auth.CaaAuthEventForwarder",
		MethodName:     "Flush",
		ExpectedPrefix: []byte{0x73, 0x42, 0x2d, 0x00, 0x06, 0x0a, 0x06, 0x02, 0x7d, 0x28, 0x12, 0x00, 0x04},
		ReplacementIL:  []byte{0x2a},
	},
	{
		Name:           "Disable MetaConfig exposure logging in MetaConfigExposureLog.Expose (ret)",
		Signature:      []byte{0x20, 0x01, 0x01, 0x0e},
		DeclaringType:  "Muse.Auth.MetaConfigExposureLog",
		MethodName:     "Expose",
		ExpectedPrefix: []byte{0x03, 0x28, 0x1f, 0x03, 0x00, 0x0a, 0x2d, 0x15},
		ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x2a},
	},
	{
		Name:           "Disable onboarding event recording in HatchOnboardingEventLogger.Record (ret)",
		Signature:      []byte{0x20, 0x05, 0x01, 0x0e, 0x0e, 0x15, 0x12, 0x80, 0xc9, 0x02, 0x0e, 0x0e, 0x0e, 0x15, 0x12, 0x80, 0xc9, 0x02, 0x0e, 0x0e},
		DeclaringType:  "Muse.Auth.HatchOnboardingEventLogger",
		MethodName:     "Record",
		ExpectedPrefix: []byte{0x05, 0x25, 0x2d, 0x06, 0x26, 0x73, 0x71, 0x01, 0x00, 0x0a},
		ExpectedMask:   []byte{0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x00, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x2a},
	},
}

// DefaultTelemetryRootPatches disable WebView2 telemetry relay in Muse.Root.dll.
var DefaultTelemetryRootPatches = []GatePatch{
	{
		Name:           "Disable WebView2 telemetry relay in EmbedTelemetryPoster.Relay (ret)",
		Signature:      []byte{0x20, 0x02, 0x01, 0x11, 0x89, 0x35, 0x02},
		DeclaringType:  "Muse.Embed.EmbedTelemetryPoster",
		MethodName:     "Relay",
		ExpectedPrefix: []byte{0x02, 0x7b, 0xda, 0x05, 0x00, 0x04, 0x6f, 0x58, 0x01, 0x00, 0x0a},
		ReplacementIL:  []byte{0x2a},
	},
}

// DefaultTelemetryCorePatches disable native Falco logging and upload in Muse.Core.dll.
var DefaultTelemetryCorePatches = []GatePatch{
	{
		Name:           "Disable Falco native log in FalcoNative.Log (return 0)",
		Signature:      []byte{0x20, 0x02, 0x08, 0x0e, 0x0e},
		DeclaringType:  "Muse.Core.Diagnostics.FalcoNative",
		MethodName:     "Log",
		ExpectedPrefix: []byte{0x02, 0x7b, 0xed, 0x13, 0x00, 0x04, 0x03, 0x04, 0x6f, 0x03, 0x4a, 0x00, 0x06, 0x2a},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
	{
		Name:           "Disable Falco upload queue in FalcoUpload.Add (ret)",
		Signature:      []byte{0x20, 0x02, 0x01, 0x0e, 0x12, 0x81, 0x1d},
		DeclaringType:  "Muse.Core.Diagnostics.FalcoUpload",
		MethodName:     "Add",
		ExpectedPrefix: []byte{0x04, 0x14, 0x6f, 0x85, 0x02, 0x00, 0x0a, 0x0a, 0x02, 0x7b, 0x02, 0x14, 0x00, 0x04},
		ReplacementIL:  []byte{0x2a},
	},
	{
		Name:           "Disable Falco upload send in FalcoUpload.Send (ret)",
		Signature:      []byte{0x20, 0x02, 0x01, 0x0e, 0x0e},
		DeclaringType:  "Muse.Core.Diagnostics.FalcoUpload",
		MethodName:     "Send",
		ExpectedPrefix: []byte{0x02, 0x7b, 0xfd, 0x13, 0x00, 0x04, 0x03, 0x04, 0x6f, 0xc0, 0x22, 0x00, 0x06},
		ReplacementIL:  []byte{0x2a},
	},
	{
		Name:           "Disable Facebook crash report upload in CrashUpload.MaySend (return false)",
		Signature:      []byte{0x00, 0x01, 0x02, 0x12, 0x81, 0x2d},
		DeclaringType:  "Muse.Core.Diagnostics.CrashUpload",
		MethodName:     "MaySend",
		ExpectedPrefix: []byte{0x02, 0x75, 0x48, 0x00, 0x00, 0x01, 0x2c, 0x5a},
		ExpectedMask:   []byte{0xff, 0xff, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff},
		ReplacementIL:  []byte{0x16, 0x2a},
	},
}

// PatchOptions controls PatchUnpackedDirWithOptions.
type PatchOptions struct {
	DryRun bool
	Force  bool // legacy flag, kept for CLI compatibility: version no longer gates patching, and Force never overrides a missing/ambiguous Analyze gate
}

// PatchUnpackedDir applies the CVM compatibility fix to Muse.Auth.dll inside an unpacked MSIX directory,
// creating .musebak backups before modifying any file.
func PatchUnpackedDir(unpackedDir string, dryRun bool) (*PatchReport, error) {
	return PatchUnpackedDirWithOptions(unpackedDir, PatchOptions{DryRun: dryRun})
}

// patchTargets is the full gate set per DLL.
func patchTargets() []struct {
	FileName string
	Patches  []GatePatch
} {
	return []struct {
		FileName string
		Patches  []GatePatch
	}{
		{FileName: "Muse.Auth.dll", Patches: append(append(append([]GatePatch(nil), DefaultAuthPatches...), DefaultTelemetryAuthPatches...), DefaultNewGateAuthPatches...)},
		{FileName: "Muse.Root.dll", Patches: append(append(append([]GatePatch(nil), DefaultRootPatches...), DefaultTelemetryRootPatches...), DefaultNewGateRootPatches...)},
		{FileName: "Muse.Core.dll", Patches: append(append([]GatePatch(nil), DefaultTelemetryCorePatches...), DefaultNewGateCorePatches...)},
	}
}

// PatchUnpackedDirWithOptions patches all three DLLs as one transaction.
// The gate is the four-state Analyze, not a version list: an unknown Muse
// version proceeds when every gate uniquely matches (patched/unpatched),
// and a known version is refused when any gate is missing/ambiguous.
// Force never overrides missing/ambiguous. Backups are hash-verified,
// writes are temp+rename with a journal, and any failure rolls all files
// back to their exact original bytes (hash-verified).
func PatchUnpackedDirWithOptions(unpackedDir string, opts PatchOptions) (*PatchReport, error) {
	// Phase 1: Analyze all three DLLs before touching anything.
	dirRep := AnalyzeDir(unpackedDir)
	pkgVersion := dirRep.PackageVersion
	rep := &PatchReport{TargetDir: unpackedDir, DryRun: opts.DryRun,
		PackageVersion: pkgVersion, EvidenceVersion: dirRep.EvidenceVersion}
	if dirRep.Verdict == VerdictBlocked {
		for _, fr := range dirRep.Files {
			if fr.Report != nil {
				rep.Gates = append(rep.Gates, prefixGates(fr.FileName, fr.Report.Results)...)
			}
		}
		rep.MethodsCount = dirRep.Total
		rep.AppliedCount = 0
		rep.AlreadyCount = dirRep.Patched
		return rep, fmt.Errorf("fail-closed: Analyze blocked patching (%s): %s",
			dirRep.Summary(), dirRep.BlockedDetail())
	}
	var plans []*filePlan
	for _, t := range patchTargets() {
		dllPath := filepath.Join(unpackedDir, t.FileName)
		data, err := os.ReadFile(dllPath)
		if err != nil {
			return rep, fmt.Errorf("target assembly not readable: %s: %w", dllPath, err)
		}
		before, err := AnalyzeAssemblyBytes(data, t.Patches)
		if err != nil {
			return rep, fmt.Errorf("analyze %s: %w", t.FileName, err)
		}
		patched, after, err := PatchAssemblyBytesStrict(data, t.Patches)
		if err != nil {
			rep.Gates = append(rep.Gates, prefixGates(t.FileName, before.Results)...)
			return rep, fmt.Errorf("patch %s: %w", t.FileName, err)
		}
		rep.MethodsCount += after.Total()
		rep.AppliedCount += before.Unpatched
		rep.AlreadyCount += before.Patched
		rep.Gates = append(rep.Gates, prefixGates(t.FileName, after.Results)...)
		rep.FilesPatched = append(rep.FilesPatched, dllPath)

		pl := &filePlan{name: t.FileName, path: dllPath, original: data, patched: patched, report: after}
		// Backup: preserve a verified existing .musebak; otherwise the
		// current bytes may become the backup only if fully unpatched.
		bakPath := dllPath + ".musebak"
		if bakData, err := os.ReadFile(bakPath); err == nil {
			if sc, ok := ReadSidecar(dllPath); ok && sc.SHA256 == sha256Hex(bakData) &&
				(sc.PackageVersion == "" || pkgVersion == "" || sc.PackageVersion == pkgVersion) {
				pl.backup = bakData
				pl.needBak = false
			} else if bakRep, berr := AnalyzeAssemblyBytes(bakData, t.Patches); berr == nil &&
				bakRep.Patched == 0 && bakRep.Missing == 0 && bakRep.Ambiguous == 0 {
				// Sidecar lost after a previous commit (P1-4): a backup
				// that analyzes fully unpatched is a verified clean
				// original; accept it and rewrite the sidecar instead
				// of dead-ending AutoFix forever.
				pl.backup = bakData
				pl.needBak = true
			}
		}
		if pl.backup == nil {
			if before.Patched > 0 {
				return rep, fmt.Errorf("fail-closed: %s already has %d patched gates but no verified .musebak; refusing to fabricate a clean backup", t.FileName, before.Patched)
			}
			pl.backup = data
			pl.needBak = true
		}
		plans = append(plans, pl)
	}
	if opts.DryRun {
		return rep, nil
	}
	if err := executeTransaction(unpackedDir, plans); err != nil {
		return rep, err
	}
	// Sidecars after commit; failure here does not unpatch, report it.
	for _, pl := range plans {
		if pl.needBak {
			if err := WriteSidecar(pl.path, pl.backup, pkgVersion); err != nil {
				return rep, fmt.Errorf("patched and verified, but sidecar write failed for %s: %w", pl.name, err)
			}
		}
	}
	return rep, nil
}

func prefixGates(file string, in []GateResult) []GateResult {
	out := make([]GateResult, len(in))
	for i, g := range in {
		g.Name = file + ": " + g.Name
		out[i] = g
	}
	return out
}

// RestoreUnpackedDir restores .musebak backups as one transaction.
func RestoreUnpackedDir(unpackedDir string) ([]string, error) {
	return RestoreUnpackedDirForce(unpackedDir, false)
}

// RestoreUnpackedDirForce verifies every backup (hash + sidecar version)
// before touching any DLL, then restores all three atomically with
// rollback to the pre-restore bytes on any failure.
func RestoreUnpackedDirForce(unpackedDir string, force bool) ([]string, error) {
	pkgVersion := PackageVersionOf(unpackedDir)
	var plans []*filePlan
	var restored []string
	for _, name := range []string{"Muse.Auth.dll", "Muse.Root.dll", "Muse.Core.dll"} {
		dllPath := filepath.Join(unpackedDir, name)
		bakPath := dllPath + ".musebak"
		bakData, err := os.ReadFile(bakPath)
		if err != nil {
			continue
		}
		sc, ok := ReadSidecar(dllPath)
		if !ok && !force {
			return nil, fmt.Errorf("fail-closed: backup %s has no sidecar; refusing restore without --force", bakPath)
		}
		if ok {
			if sc.SHA256 != sha256Hex(bakData) {
				return nil, fmt.Errorf("backup %s hash mismatch with sidecar; refusing restore", bakPath)
			}
			if sc.PackageVersion != "" && pkgVersion != "" && sc.PackageVersion != pkgVersion && !force {
				return nil, fmt.Errorf("backup was taken from package %s but current package is %s; refusing restore without --force", sc.PackageVersion, pkgVersion)
			}
		}
		current, err := os.ReadFile(dllPath)
		if err != nil {
			return nil, err
		}
		plans = append(plans, &filePlan{
			name: name, path: dllPath, original: current,
			patched: bakData, backup: bakData, needBak: false,
		})
		restored = append(restored, dllPath)
	}
	if len(plans) == 0 {
		return nil, fmt.Errorf("no .musebak backups found in %s", unpackedDir)
	}
	if err := executeTransaction(unpackedDir, plans); err != nil {
		return nil, err
	}
	return restored, nil
}

// PatchDotNetAssemblyBytes is the strict patcher: it fails closed unless
// every gate is uniquely matched. Count is gates applied by this call.
func PatchDotNetAssemblyBytes(raw []byte, patches []GatePatch) ([]byte, int, error) {
	before, err := AnalyzeAssemblyBytes(raw, patches)
	if err != nil {
		return nil, 0, err
	}
	out, _, err := PatchAssemblyBytesStrict(raw, patches)
	if err != nil {
		return nil, 0, err
	}
	return out, before.Unpatched, nil
}

func bytesMatchAt(buf []byte, ilStart, ilLen, offset int, expected []byte) bool {
	return bytesMatchMaskedAt(buf, ilStart, ilLen, offset, expected, nil)
}

func bytesMatchMaskedAt(buf []byte, ilStart, ilLen, offset int, expected, mask []byte) bool {
	if len(expected) == 0 {
		return true
	}
	if offset < 0 || offset+len(expected) > ilLen {
		return false
	}
	for k, b := range expected {
		if k < len(mask) && mask[k] == 0 {
			continue
		}
		if buf[ilStart+offset+k] != b {
			return false
		}
	}
	return true
}

type sliceReaderAt []byte

func bytesReaderAt(b []byte) sliceReaderAt { return sliceReaderAt(b) }

func (s sliceReaderAt) ReadAt(p []byte, off int64) (int, error) {
	if off < 0 || int(off) >= len(s) {
		return 0, fmt.Errorf("offset out of range")
	}
	n := copy(p, s[off:])
	return n, nil
}

func maxU32(a, b uint32) uint32 {
	if a > b {
		return a
	}
	return b
}

// IsUnpackedPatched is honest: true only when AnalyzeDir verdict is
// patched — every gate in all three DLLs analyzes as patched and a
// hash-verified, version-compatible .musebak exists for each. Package
// version alone never makes this true.
func IsUnpackedPatched(unpackedDir string) bool {
	if strings.TrimSpace(unpackedDir) == "" {
		return false
	}
	return AnalyzeDir(unpackedDir).Verdict == VerdictPatched
}
