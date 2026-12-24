package report

import (
	"encoding/json"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestBuildReportPayloadExactWhitelist(t *testing.T) {
	longErr := "all exits failed: dial tcp 137.184.89.151:19999: i/o timeout " + strings.Repeat("x", 800)
	longLog := strings.Repeat("2026-12-24 log line OK\n", 2000)
	body, _, ok := BuildReportPayload(ErrorReport{
		CleanerVersion: "0.8.0-beta.12",
		MuseVersion:    "7.16.0.0",
		WindowsVersion: "Windows 11 26100",
		Stage:          "AutoFix",
		ReasonCategory: "internal_proxy",
		ConnectionMode: "internal",
		ExitCountry:    "gb",
		ErrorText:      longErr,
		LogText:        longLog,
	})
	if !ok {
		t.Fatal("expected payload to build")
	}
	if len(body) > MaxReportBodyBytes {
		t.Fatalf("body exceeds %d bytes: got %d", MaxReportBodyBytes, len(body))
	}
	var m map[string]any
	if err := json.Unmarshal(body, &m); err != nil {
		t.Fatalf("invalid json: %v", err)
	}
	allowed := map[string]bool{
		"cleaner_version": true,
		"muse_version":    true,
		"windows_version": true,
		"stage":           true,
		"reason_category": true,
		"connection_mode": true,
		"exit_country":    true,
		"error_text":      true,
		"log_text":        true,
	}
	for k := range m {
		if !allowed[k] {
			t.Fatalf("disallowed field in payload: %s", k)
		}
	}
	if m["stage"] != "autofix" {
		t.Fatalf("expected lowercase stage autofix, got %v", m["stage"])
	}
	if m["exit_country"] != "GB" {
		t.Fatalf("expected uppercase exit_country GB, got %v", m["exit_country"])
	}
	et, _ := m["error_text"].(string)
	if utf8.RuneCountInString(et) > MaxErrorTextRunes {
		t.Fatalf("error_text exceeds %d runes: got %d", MaxErrorTextRunes, utf8.RuneCountInString(et))
	}
	lt, _ := m["log_text"].(string)
	if utf8.RuneCountInString(lt) > MaxLogTextRunes {
		t.Fatalf("log_text exceeds %d runes: got %d", MaxLogTextRunes, utf8.RuneCountInString(lt))
	}
}
