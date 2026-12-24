package envsync

import (
	"testing"

	"github.com/dalroot/muse-cleaner/pkg/win32"
)

func fullJournal() EnvBackup {
	b := EnvBackup{Version: 3, Timezone: "Iran Standard Time"}
	for id, typ := range expectedEnvValues() {
		// split key\x00name
		for i := 0; i < len(id); i++ {
			if id[i] == 0 {
				data, _ := win32.EncodeRegString("244")
				b.Values = append(b.Values, regValueBackup{
					Key: id[:i], Name: id[i+1:], Present: true, Type: typ, Data: data,
				})
			}
		}
	}
	return b
}

func TestValidateEnvBackupAllowlist(t *testing.T) {
	if err := validateEnvBackup(fullJournal()); err != nil {
		t.Fatalf("full journal rejected: %v", err)
	}
	b := fullJournal()
	b.Values = append(b.Values, regValueBackup{Key: `Software\Microsoft\Windows\CurrentVersion\Run`, Name: "evil", Present: true, Type: win32.RegSZ})
	if err := validateEnvBackup(b); err == nil {
		t.Fatal("registry injection via backup accepted")
	}
	b = fullJournal()
	b.Values = b.Values[:len(b.Values)-1]
	if err := validateEnvBackup(b); err == nil {
		t.Fatal("partial journal accepted")
	}
	b = fullJournal()
	b.Values = append(b.Values, b.Values[0])
	if err := validateEnvBackup(b); err == nil {
		t.Fatal("duplicate value accepted")
	}
	b = fullJournal()
	b.Timezone = `Iran" & calc & "`
	if err := validateEnvBackup(b); err == nil {
		t.Fatal("timezone injection accepted")
	}
}

func TestValuesEqual(t *testing.T) {
	a := []regValueBackup{{Key: "k", Name: "n", Present: true, Type: 1, Data: []byte{1, 2}}}
	if !valuesEqual(a, a) {
		t.Fatal("identical values not equal")
	}
	b := []regValueBackup{{Key: "k", Name: "n", Present: true, Type: 1, Data: []byte{1, 3}}}
	if valuesEqual(a, b) {
		t.Fatal("different values equal")
	}
}
