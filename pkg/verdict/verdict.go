// Package verdict is the honest multi-section AutoFix verdict.
//
// A single green light used to mean only "traffic went through the
// proxy". That hid four other questions the user actually cares about:
// are the gate patches applied (Analyze), is the environment synced,
// is the firewall fence up, and will the server admit the account.
// The first four are measurable locally; server admission is not, and
// this package never lets it read as measured: the admission section
// is always Unknown, and Green() requires every measurable section to
// be OK (or explicitly NotApplicable, e.g. the fence in TUN mode)
// while stating that admission remains the server's decision.
package verdict

import (
	"fmt"
	"strings"
)

// Status is one section's measured state.
type Status int

const (
	// Unknown: not measured, or measured and inconclusive. Never green.
	Unknown Status = iota
	// OK: measured and passing.
	OK
	// Fail: measured and failing.
	Fail
	// NotApplicable: the section does not apply in this mode (fence in
	// TUN mode, where the tunnel captures traffic at the route level).
	// It does not block green, but it is always shown, never hidden.
	NotApplicable
)

func (s Status) String() string {
	switch s {
	case OK:
		return "ok"
	case Fail:
		return "fail"
	case NotApplicable:
		return "n/a"
	default:
		return "unknown"
	}
}

// Section keys, in display order.
const (
	KeyConnection = "connection"
	KeyGates      = "gates"
	KeyEnv        = "environment"
	KeyFence      = "fence"
	KeyAdmission  = "admission"
)

// MeasurableKeys are the sections that must all pass for green.
// Admission is deliberately absent: it cannot be measured locally.
var MeasurableKeys = []string{KeyConnection, KeyGates, KeyEnv, KeyFence}

// Section is one part of the verdict.
type Section struct {
	Key    string
	Status Status
	Detail string
}

// Report is a headline plus the five sections. Headline is the exact
// English verdict string the i18n tables map; the sections carry the
// per-part evidence underneath it.
type Report struct {
	Headline string
	Sections []Section
}

// New returns a report with every section Unknown; callers Set the
// sections they actually measured. Admission starts (and stays)
// Unknown with its standing explanation.
func New(headline string) Report {
	r := Report{Headline: headline}
	for _, k := range MeasurableKeys {
		r.Sections = append(r.Sections, Section{Key: k, Status: Unknown, Detail: "not measured"})
	}
	r.Sections = append(r.Sections, Section{
		Key:    KeyAdmission,
		Status: Unknown,
		Detail: "unknown: admission is decided by the server, not by this tool",
	})
	return r
}

// Set records a measured section. Admission cannot be set to anything
// but Unknown: no local measurement proves server admission, and
// pretending otherwise is exactly the false green this package exists
// to prevent.
func (r *Report) Set(key string, status Status, detail string) {
	if key == KeyAdmission {
		// Forced, detail included: a caller-supplied "admitted!"
		// detail would read as measured admission.
		status = Unknown
		detail = "unknown: admission is decided by the server, not by this tool"
	}
	for i := range r.Sections {
		if r.Sections[i].Key == key {
			r.Sections[i] = Section{Key: key, Status: status, Detail: detail}
			return
		}
	}
	r.Sections = append(r.Sections, Section{Key: key, Status: status, Detail: detail})
}

// Section returns the section for key, or an Unknown section.
func (r Report) Section(key string) Section {
	for _, s := range r.Sections {
		if s.Key == key {
			return s
		}
	}
	return Section{Key: key, Status: Unknown, Detail: "not measured"}
}

// Green is true only when every measurable section is OK or
// NotApplicable. Unknown and Fail both block green. Admission never
// blocks and never passes: it is shown as unknown either way.
func (r Report) Green() bool {
	for _, k := range MeasurableKeys {
		switch r.Section(k).Status {
		case OK, NotApplicable:
		default:
			return false
		}
	}
	return true
}

// Labels carries localized section names and status words for Render.
type Labels struct {
	Names    map[string]string // key -> localized name
	Statuses map[Status]string // status -> localized word
}

// EnglishLabels is the CLI/TUI label set.
func EnglishLabels() Labels {
	return Labels{
		Names: map[string]string{
			KeyConnection: "Connection",
			KeyGates:      "Gates (Analyze)",
			KeyEnv:        "Environment",
			KeyFence:      "Fence",
			KeyAdmission:  "Server admission",
		},
		Statuses: map[Status]string{
			OK:            "OK",
			Fail:          "FAIL",
			Unknown:       "UNKNOWN",
			NotApplicable: "N/A",
		},
	}
}

// Render formats headline + one line per section. headline is passed
// separately so the GUI can substitute its localized headline while
// the section evidence stays identical.
func (r Report) Render(headline string, labels Labels) string {
	if headline == "" {
		headline = r.Headline
	}
	var b strings.Builder
	b.WriteString(headline)
	for _, s := range r.Sections {
		name := labels.Names[s.Key]
		if name == "" {
			name = s.Key
		}
		word := labels.Statuses[s.Status]
		if word == "" {
			word = strings.ToUpper(s.Status.String())
		}
		fmt.Fprintf(&b, "\n- %s: %s", name, word)
		if s.Detail != "" {
			fmt.Fprintf(&b, " — %s", s.Detail)
		}
	}
	return b.String()
}
