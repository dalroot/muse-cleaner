package verdict

import (
	"strings"
	"testing"
)

func allOK() Report {
	r := New("ALL GOOD")
	r.Set(KeyConnection, OK, "proxied, no bypass")
	r.Set(KeyGates, OK, "60/60 patched")
	r.Set(KeyEnv, OK, "TZ/locale/GeoID synced")
	r.Set(KeyFence, OK, "6 rules verified")
	return r
}

func TestGreenRequiresEveryMeasurableSection(t *testing.T) {
	if !allOK().Green() {
		t.Fatal("all measurable OK must be green")
	}
	for _, k := range MeasurableKeys {
		for _, st := range []Status{Unknown, Fail} {
			r := allOK()
			r.Set(k, st, "x")
			if r.Green() {
				t.Fatalf("section %s=%s must block green", k, st)
			}
		}
	}
	// Nothing measured: not green (the old connection-only green).
	if New("x").Green() {
		t.Fatal("unmeasured report must not be green")
	}
	// Connection alone: not green.
	r := New("x")
	r.Set(KeyConnection, OK, "proxied")
	if r.Green() {
		t.Fatal("connection-only must not be green")
	}
}

func TestAdmissionIsAlwaysUnknown(t *testing.T) {
	r := allOK()
	r.Set(KeyAdmission, OK, "admitted!")
	if got := r.Section(KeyAdmission).Status; got != Unknown {
		t.Fatalf("admission status = %s, want unknown", got)
	}
	out := r.Render("", EnglishLabels())
	if !strings.Contains(out, "Server admission: UNKNOWN") {
		t.Fatalf("render must state admission unknown:\n%s", out)
	}
	if !strings.Contains(out, "decided by the server") {
		t.Fatalf("render must say admission is the server's:\n%s", out)
	}
}

func TestNotApplicableFenceDoesNotBlockGreen(t *testing.T) {
	r := allOK()
	r.Set(KeyFence, NotApplicable, "TUN mode: route-level capture")
	if !r.Green() {
		t.Fatal("TUN fence n/a with everything else OK must be green")
	}
	out := r.Render("", EnglishLabels())
	if !strings.Contains(out, "Fence: N/A") {
		t.Fatalf("n/a fence must still be shown:\n%s", out)
	}
}

func TestRenderShowsEverySection(t *testing.T) {
	out := allOK().Render("", EnglishLabels())
	for _, want := range []string{"ALL GOOD", "Connection: OK", "Gates (Analyze): OK", "Environment: OK", "Fence: OK", "Server admission: UNKNOWN"} {
		if !strings.Contains(out, want) {
			t.Fatalf("render missing %q:\n%s", want, out)
		}
	}
}
