package envsync

import (
	"bytes"
	"fmt"
	"os"
	"strconv"
	"strings"
	"time"

	"github.com/dalroot/muse-cleaner/pkg/win32"
)

// Per-apply environment journal (full-code-review 2026-12-24, cause 1).
//
// The old backup was written once in the lifetime of the machine and
// every external restore/rollback returned to that first-ever state,
// silently undoing legitimate later changes (travel, manual fixes).
// Now every Apply writes a fresh journal BEFORE mutating anything:
//
//   - Values/Timezone: the exact state before THIS apply. If a previous
//     journal is still in effect (current state == its applied state),
//     the pre-state is carried over from that journal, so applying twice
//     in a row never captures the synced state as the "original".
//   - AppliedValues/AppliedTimezone: what this apply is about to set.
//     Restore refuses to run when the current state no longer matches
//     the applied state, instead of overwriting changes the user made
//     after the apply.
//   - After a successful restore the journal is marked restored and a
//     second restore is a no-op, so a stale journal can never resurrect
//     an ancient state.
//
// Legacy backups: a v1 file's Locale/GeoID are the true originals for
// LocaleName/Nation (the old code synced exactly those, so snapshotting
// current values on upgrade locked the synced values in as "original").
// A v2 file whose values differ from the current state is treated as
// the pre-sync original of an apply still in effect.

func expectedEnvValues() map[string]uint32 {
	out := map[string]uint32{}
	out[intlKey+"\x00LocaleName"] = win32.RegSZ
	for _, fv := range formatValues {
		out[intlKey+"\x00"+fv.name] = win32.RegSZ
	}
	out[geoKey+"\x00Nation"] = win32.RegSZ
	out[geoKey+"\x00Name"] = win32.RegSZ
	out[intlUserProfileKey+"\x00Languages"] = win32.RegMultiSZ
	out[desktopKey+"\x00PreferredUILanguages"] = win32.RegMultiSZ
	return out
}

// validateEnvBackup is the allowlist gate for restore (P1-2/P1-3): the
// backup file is user-editable, so restore must never write arbitrary
// registry keys from it, and a partial backup must not report success.
func validateEnvBackup(b EnvBackup) error {
	if strings.ContainsAny(b.Timezone, "\\\"'") || strings.Contains(b.Timezone, "..") {
		return fmt.Errorf("env backup timezone %q is not a plain timezone name", b.Timezone)
	}
	expected := expectedEnvValues()
	seen := map[string]bool{}
	for _, v := range b.Values {
		id := v.Key + "\x00" + v.Name
		typ, ok := expected[id]
		if !ok {
			return fmt.Errorf("env backup contains unexpected value %s\\%s; refusing restore", v.Key, v.Name)
		}
		if seen[id] {
			return fmt.Errorf("env backup contains duplicate value %s\\%s; refusing restore", v.Key, v.Name)
		}
		seen[id] = true
		if v.Present && v.Type != typ {
			return fmt.Errorf("env backup value %s\\%s has type %d, want %d; refusing restore", v.Key, v.Name, v.Type, typ)
		}
	}
	for _, v := range b.AppliedValues {
		if _, ok := expected[v.Key+"\x00"+v.Name]; !ok {
			return fmt.Errorf("env journal applied set contains unexpected value %s\\%s; refusing restore", v.Key, v.Name)
		}
	}
	if b.Version >= 3 {
		if b.Timezone == "" {
			return fmt.Errorf("env journal has no timezone; refusing partial restore")
		}
		if len(b.Values) != len(expected) {
			return fmt.Errorf("env journal has %d values, want %d; refusing partial restore", len(b.Values), len(expected))
		}
	}
	if len(b.Values) > 0 {
		nation := false
		for _, v := range b.Values {
			if v.Key == geoKey && v.Name == "Nation" {
				nation = true
				if !v.Present {
					return fmt.Errorf("env backup Nation was absent; native GeoID cannot be restored exactly, refusing partial restore")
				}
				if id, err := strconv.Atoi(decodeRegString(v.Data)); err != nil || id <= 0 {
					return fmt.Errorf("env backup Nation %q unparsable; refusing restore", decodeRegString(v.Data))
				}
			}
		}
		if !nation {
			return fmt.Errorf("env backup has no Nation value; refusing partial restore")
		}
	}
	return nil
}

func valuesEqual(a, b []regValueBackup) bool {
	if len(a) != len(b) {
		return false
	}
	byID := make(map[string]regValueBackup, len(b))
	for _, v := range b {
		byID[v.Key+"\x00"+v.Name] = v
	}
	for _, v := range a {
		o, ok := byID[v.Key+"\x00"+v.Name]
		if !ok || o.Present != v.Present || o.Type != v.Type || !bytes.Equal(o.Data, v.Data) {
			return false
		}
	}
	return true
}

func planAsBackups(plan []regAssignment) []regValueBackup {
	out := make([]regValueBackup, 0, len(plan))
	for _, a := range plan {
		out = append(out, regValueBackup{Key: a.Key, Name: a.Name, Present: true, Type: a.Type, Data: a.Data})
	}
	return out
}

// writeApplyJournal persists the per-apply journal before any mutation.
// snapshot/prevTZ are the freshly read current state.
func writeApplyJournal(store regStore, plan []regAssignment, geo *GeoProfile, snapshot []regValueBackup, prevTZ string) ([]regValueBackup, string, error) {
	path, err := envBackupPath()
	if err != nil {
		return nil, "", err
	}
	pre, preTZ := snapshot, prevTZ
	existing, err := readEnvBackup(path)
	switch {
	case err == nil && existing.Version >= 3 && !existing.Restored &&
		len(existing.AppliedValues) > 0 && valuesEqual(snapshot, existing.AppliedValues) &&
		prevTZ == existing.AppliedTimezone:
		// Previous apply still in effect: keep its pre-state so the
		// synced values are never captured as the original.
		pre, preTZ = existing.Values, existing.Timezone
	case err == nil && existing.Version == 1:
		// v1 upgrade: LocaleName/Nation originals come from the v1
		// fields, never from the (possibly already synced) current
		// registry values.
		pre = append([]regValueBackup(nil), snapshot...)
		for i := range pre {
			switch {
			case pre[i].Key == intlKey && pre[i].Name == "LocaleName" && existing.Locale != "":
				if data, encErr := win32.EncodeRegString(existing.Locale); encErr == nil {
					pre[i] = regValueBackup{Key: pre[i].Key, Name: pre[i].Name, Present: true, Type: win32.RegSZ, Data: data}
				}
			case pre[i].Key == geoKey && pre[i].Name == "Nation" && existing.GeoID != "":
				if data, encErr := win32.EncodeRegString(existing.GeoID); encErr == nil {
					pre[i] = regValueBackup{Key: pre[i].Key, Name: pre[i].Name, Present: true, Type: win32.RegSZ, Data: data}
				}
			}
		}
		if existing.Timezone != "" {
			preTZ = existing.Timezone
		}
	case err == nil && existing.Version == 2 && len(existing.Values) > 0 &&
		!valuesEqual(snapshot, existing.Values):
		// Legacy v2 backup with a diverged current state: an old apply
		// is still in effect, so the v2 values are the pre-sync
		// originals. (When current == backup, the fresh snapshot is
		// identical anyway and the journal simply refreshes.)
		pre = existing.Values
		if existing.Timezone != "" {
			preTZ = existing.Timezone
		}
	case err != nil && !os.IsNotExist(err):
		return nil, "", err
	}
	journal := EnvBackup{
		Version:         3,
		Timezone:        preTZ,
		Locale:          CurrentUserLocale(),
		GeoID:           CurrentGeoID(),
		Values:          pre,
		AppliedValues:   planAsBackups(plan),
		AppliedTimezone: geo.WindowsTimezone,
		AppliedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if err := validateEnvBackup(journal); err != nil {
		return nil, "", err
	}
	if err := writeEnvBackup(path, journal); err != nil {
		return nil, "", err
	}
	return pre, preTZ, nil
}

// invalidateEnvJournal marks the journal restored after a successful
// restore or a successful internal rollback of a failed apply.
func invalidateEnvJournal() error {
	path, err := envBackupPath()
	if err != nil {
		return err
	}
	b, err := readEnvBackup(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil
		}
		return err
	}
	if b.Restored {
		return nil
	}
	b.Restored = true
	return writeEnvBackup(path, b)
}

// checkJournalStillApplied refuses an external restore when the user
// has changed the environment since the apply, so their newer state is
// never silently overwritten by the journal's pre-state.
func checkJournalStillApplied(store regStore, b EnvBackup) error {
	if b.Version < 3 || len(b.AppliedValues) == 0 {
		return nil
	}
	plan := make([]regAssignment, 0, len(b.AppliedValues))
	for _, v := range b.AppliedValues {
		plan = append(plan, regAssignment{Key: v.Key, Name: v.Name, Type: v.Type, Data: v.Data})
	}
	current, err := snapshotAssignments(store, plan)
	if err != nil {
		return err
	}
	if !valuesEqual(current, b.AppliedValues) {
		return fmt.Errorf("environment changed since the cleaner applied it; refusing to overwrite your newer settings (restore the values manually or re-run AutoFix first)")
	}
	if b.AppliedTimezone != "" {
		if tz, err := CurrentWindowsTimezone(); err == nil && tz != b.AppliedTimezone {
			return fmt.Errorf("timezone changed since the cleaner applied it (%q, journal applied %q); refusing to overwrite your newer setting", tz, b.AppliedTimezone)
		}
	}
	return nil
}
