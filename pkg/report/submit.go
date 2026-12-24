package report

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"strings"
	"time"
	"unicode/utf8"
)

const (
	// ReportEndpoint is the Luna-defined Worker endpoint for anonymous
	// error reports (forwarded to @MuseCleanerReportsBot).
	ReportEndpoint = "https://muse-cleaner-reports.roozaneh.workers.dev/report"

	MaxReportBodyBytes = 65536
	MaxErrorTextRunes  = 500
	MaxLogTextRunes    = 30000
)

// Exact whitelisted JSON contract. Do NOT add extra fields — the Worker
// rejects unknown keys with HTTP 400.
type ErrorReport struct {
	CleanerVersion string `json:"cleaner_version"`
	MuseVersion    string `json:"muse_version,omitempty"`
	WindowsVersion string `json:"windows_version,omitempty"`
	Stage          string `json:"stage"`
	ReasonCategory string `json:"reason_category"`
	ConnectionMode string `json:"connection_mode"`
	ExitCountry    string `json:"exit_country,omitempty"`
	ErrorText      string `json:"error_text,omitempty"`
	LogText        string `json:"log_text,omitempty"`
}

// NormalizeReasonCategory enforces the exact Worker enum:
// waitlist | card | region | vm_lease | network | internal_proxy | gates | other.
func NormalizeReasonCategory(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "waitlist", "card", "region", "vm_lease", "network", "internal_proxy", "gates", "other":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "other"
	}
}

// NormalizeStage enforces lowercase stage slugs.
func NormalizeStage(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "autofix", "exit_guard", "patch", "launch", "doctor", "ping", "selftest":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "autofix"
	}
}

// ClassifyReason derives the exact allowed reason_category from an AutoFix
// error/verdict string.
func ClassifyReason(text string) string {
	l := strings.ToLower(text)
	switch {
	case strings.Contains(l, "internal proxy") || strings.Contains(l, "all exits failed"):
		return "internal_proxy"
	case strings.Contains(l, "gate") || strings.Contains(l, "patch") || strings.Contains(l, "musebak") || strings.Contains(l, "register unpacked"):
		return "gates"
	case strings.Contains(l, "region") || strings.Contains(l, "launched market") || strings.Contains(l, "iran") || strings.Contains(l, "unsupported"):
		return "region"
	case strings.Contains(l, "waitlist"):
		return "waitlist"
	case strings.Contains(l, "card") || strings.Contains(l, "ccv") || strings.Contains(l, "age"):
		return "card"
	case strings.Contains(l, "vm_lease") || strings.Contains(l, "vm lease") || strings.Contains(l, "cold-lease"):
		return "vm_lease"
	case strings.Contains(l, "timeout") || strings.Contains(l, "proxy") || strings.Contains(l, "firewall") || strings.Contains(l, "dns") || strings.Contains(l, "unreachable") || strings.Contains(l, "split-tunnel") || strings.Contains(l, "geo"):
		return "network"
	default:
		return "other"
	}
}

// NormalizeConnectionMode enforces: internal | tunnel | local_proxy.
func NormalizeConnectionMode(s string) string {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "internal", "tunnel", "local_proxy":
		return strings.ToLower(strings.TrimSpace(s))
	default:
		return "local_proxy"
	}
}

func truncateRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[:max])
}

func tailRunes(s string, max int) string {
	s = strings.TrimSpace(s)
	if utf8.RuneCountInString(s) <= max {
		return s
	}
	r := []rune(s)
	return string(r[len(r)-max:])
}

// ReadLogTail reads the latest sanitized portion of a run log file (up to maxRunes).
func ReadLogTail(path string, maxRunes int) string {
	if path == "" || maxRunes <= 0 {
		return ""
	}
	b, err := os.ReadFile(path)
	if err != nil || len(b) == 0 {
		return ""
	}
	// Avoid regex-redacting megabytes of historic logs.
	const rawCap = 120 * 1024
	if len(b) > rawCap {
		b = b[len(b)-rawCap:]
	}
	return tailRunes(Redact(string(b)), maxRunes)
}

// BuildReportPayload enforces the exact whitelist, enums, redaction,
// 500-rune error_text cap, 30000-rune log_text cap, and 65536-byte body cap.
func BuildReportPayload(rep ErrorReport) ([]byte, ErrorReport, bool) {
	rep.CleanerVersion = truncateRunes(rep.CleanerVersion, 48)
	if rep.CleanerVersion == "" {
		rep.CleanerVersion = "unknown"
	}
	if rep.MuseVersion == "" {
		rep.MuseVersion = "unknown"
	}
	rep.MuseVersion = truncateRunes(rep.MuseVersion, 32)
	if rep.WindowsVersion == "" {
		rep.WindowsVersion = DetectWindowsVersion()
	}
	rep.WindowsVersion = truncateRunes(rep.WindowsVersion, 64)
	rep.Stage = NormalizeStage(rep.Stage)
	rep.ReasonCategory = NormalizeReasonCategory(rep.ReasonCategory)
	rep.ConnectionMode = NormalizeConnectionMode(rep.ConnectionMode)
	rep.ExitCountry = truncateRunes(strings.ToUpper(rep.ExitCountry), 8)

	if rep.ErrorText != "" {
		rep.ErrorText = truncateRunes(Redact(rep.ErrorText), MaxErrorTextRunes)
	}
	if rep.LogText != "" {
		rep.LogText = tailRunes(Redact(rep.LogText), MaxLogTextRunes)
	}

	b, err := json.Marshal(rep)
	if err != nil {
		return nil, rep, false
	}
	if len(b) > MaxReportBodyBytes {
		// Trim log_text down to fit cleanly within 65536 bytes.
		limit := 18000
		for len(b) > MaxReportBodyBytes && limit >= 0 {
			rep.LogText = tailRunes(rep.LogText, limit)
			b, err = json.Marshal(rep)
			if err != nil {
				return nil, rep, false
			}
			limit -= 4000
		}
		if len(b) > MaxReportBodyBytes {
			rep.LogText = ""
			rep.ErrorText = truncateRunes(rep.ErrorText, 200)
			b, err = json.Marshal(rep)
			if err != nil || len(b) > MaxReportBodyBytes {
				return nil, rep, false
			}
		}
	}
	return b, rep, true
}

// Submit sends a sanitized error report to ReportEndpoint.
// Returns HTTP status (201 Created, 200 duplicate, etc.).
func Submit(ctx context.Context, client *http.Client, rep ErrorReport) (int, error) {
	body, norm, ok := BuildReportPayload(rep)
	if !ok {
		return 0, nil
	}
	if ctx == nil {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
	}
	if client == nil {
		client = &http.Client{Timeout: 6 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, ReportEndpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "MuseCleaner/"+norm.CleanerVersion)

	resp, err := client.Do(req)
	if err != nil {
		return 0, err
	}
	defer resp.Body.Close()
	return resp.StatusCode, nil
}

// SubmitAsync fires the report in the background and silently swallows any error.
func SubmitAsync(rep ErrorReport) {
	go func() {
		defer func() { _ = recover() }()
		ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
		defer cancel()
		_, _ = Submit(ctx, nil, rep)
	}()
}
