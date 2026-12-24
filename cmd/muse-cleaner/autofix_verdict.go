package main

import "github.com/dalroot/muse-cleaner/pkg/verdict"

// AutoFix headlines. ALL GOOD is reserved for verdict.Report.Green():
// every measurable section (connection, gates via Analyze,
// environment, fence) passing, with server admission still shown as
// unknown. Anything else is NOT FULLY FIXED / NOT FIXED / NO
// CONNECTIONS, with the section list saying exactly which part is
// not green and why.
const (
	headlineAllGood    = "ALL GOOD: Muse traffic goes through the local proxy, no direct path (TCP v4+v6 + UDP snapshot)."
	headlineAllGoodTUN = "ALL GOOD (TUN): Muse traffic leaves through the tunnel adapter; direct sockets are expected in TUN mode and the exit was verified in a launched market."
	headlinePartial    = "NOT FULLY FIXED: some measured sections are not green; see the section list below."
	headlineNoConns    = "NO CONNECTIONS SEEN YET: use Muse for a few seconds, then run Verify."
)

// renderAutoFixVerdictEN is the CLI/TUI rendering (English, matching
// the run log a user pastes into support).
func renderAutoFixVerdictEN(rep verdict.Report) string {
	return rep.Render(rep.Headline, verdict.EnglishLabels())
}

// renderAutoFixVerdictLocalized is the GUI rendering: localized
// headline and section labels, identical section evidence. Detail
// strings stay English (they carry counts, paths and gate names).
func renderAutoFixVerdictLocalized(rep verdict.Report) string {
	s := S()
	labels := verdict.Labels{
		Names: map[string]string{
			verdict.KeyConnection: s.SectionConnection,
			verdict.KeyGates:      s.SectionGates,
			verdict.KeyEnv:        s.SectionEnv,
			verdict.KeyFence:      s.SectionFence,
			verdict.KeyAdmission:  s.SectionAdmission,
		},
		Statuses: map[verdict.Status]string{
			verdict.OK:            s.StatusOK,
			verdict.Fail:          s.StatusFail,
			verdict.Unknown:       s.StatusUnknown,
			verdict.NotApplicable: s.StatusNA,
		},
	}
	return rep.Render(localizeAutoFixVerdict(rep.Headline), labels)
}
