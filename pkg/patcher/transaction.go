package patcher

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// journalEntry records one file in a patch/restore transaction.
type journalEntry struct {
	File          string `json:"file"`
	OriginalSHA   string `json:"originalSha256"`
	BackupSHA     string `json:"backupSha256"`
	PatchedSHA    string `json:"patchedSha256"`
	BackupExisted bool   `json:"backupExisted"`
}

type patchJournal struct {
	StartedUTC string         `json:"startedUtc"`
	State      string         `json:"state"` // prepared|committed|rolled-back
	Entries    []journalEntry `json:"entries"`
}

func journalPath(dir string) string { return filepath.Join(dir, ".muse-patch-journal.json") }

func writeJournal(dir string, j *patchJournal) error {
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return err
	}
	return writeFileAtomic(journalPath(dir), data)
}

// writeFileAtomic writes via temp file in the same directory + rename,
// fsyncing before rename so a crash never leaves a torn target.
func writeFileAtomic(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, ".muse-tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func verifyFileHash(path, wantSHA string) error {
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if got := sha256Hex(data); got != wantSHA {
		return fmt.Errorf("%s hash %s, want %s", filepath.Base(path), got, wantSHA)
	}
	return nil
}

// filePlan is one DLL's fully computed transaction step.
type filePlan struct {
	name     string
	path     string
	original []byte
	patched  []byte
	backup   []byte // clean original to preserve in .musebak
	needBak  bool
	report   *AssemblyReport
}

// executeTransaction applies all file plans or rolls every file back to its
// exact original bytes. Rollback is verified by hash per file.
func executeTransaction(dir string, plans []*filePlan) error {
	j := &patchJournal{StartedUTC: time.Now().UTC().Format(time.RFC3339), State: "prepared"}
	for _, pl := range plans {
		j.Entries = append(j.Entries, journalEntry{
			File:          pl.name,
			OriginalSHA:   sha256Hex(pl.original),
			BackupSHA:     sha256Hex(pl.backup),
			PatchedSHA:    sha256Hex(pl.patched),
			BackupExisted: !pl.needBak,
		})
	}
	if err := writeJournal(dir, j); err != nil {
		return fmt.Errorf("write journal: %w", err)
	}
	rollback := func(cause error) error {
		var rbErrs []string
		for _, pl := range plans {
			if verifyFileHash(pl.path, sha256Hex(pl.original)) == nil {
				continue // never changed, or already restored
			}
			if err := writeFileAtomic(pl.path, pl.original); err != nil {
				rbErrs = append(rbErrs, fmt.Sprintf("%s restore: %v", pl.name, err))
				continue
			}
			if err := verifyFileHash(pl.path, sha256Hex(pl.original)); err != nil {
				rbErrs = append(rbErrs, err.Error())
			}
		}
		j.State = "rolled-back"
		_ = writeJournal(dir, j)
		if len(rbErrs) > 0 {
			return fmt.Errorf("%w; ROLLBACK INCOMPLETE: %v (journal kept at %s)", cause, rbErrs, journalPath(dir))
		}
		_ = os.Remove(journalPath(dir))
		return fmt.Errorf("%w; rolled back all %d files, hashes verified", cause, len(plans))
	}

	// Backups first, verified by hash, before any DLL is touched.
	for _, pl := range plans {
		if pl.needBak {
			if err := writeFileAtomic(pl.path+".musebak", pl.backup); err != nil {
				return rollback(fmt.Errorf("write backup %s: %w", pl.name, err))
			}
		}
		if err := verifyFileHash(pl.path+".musebak", sha256Hex(pl.backup)); err != nil {
			return rollback(fmt.Errorf("backup verify: %w", err))
		}
	}
	for _, pl := range plans {
		if err := writeFileAtomic(pl.path, pl.patched); err != nil {
			return rollback(fmt.Errorf("write patched %s: %w", pl.name, err))
		}
		if err := verifyFileHash(pl.path, sha256Hex(pl.patched)); err != nil {
			return rollback(fmt.Errorf("patched verify: %w", err))
		}
	}
	j.State = "committed"
	if err := writeJournal(dir, j); err != nil {
		return rollback(fmt.Errorf("commit journal: %w", err))
	}
	_ = os.Remove(journalPath(dir))
	return nil
}
