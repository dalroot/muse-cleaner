package i18n

import (
	"reflect"
	"strings"
	"testing"
)

// Every string field must be filled in both tables: a missing Persian
// entry would show a blank label instead of failing loudly here.
func TestTablesComplete(t *testing.T) {
	for _, lang := range []Lang{EN, FA} {
		s := For(lang)
		v := reflect.ValueOf(s)
		typ := v.Type()
		for i := 0; i < v.NumField(); i++ {
			f := typ.Field(i)
			if f.Type.Kind() == reflect.String && v.Field(i).String() == "" {
				t.Errorf("lang %s: field %s is empty", lang, f.Name)
			}
		}
		if len(s.AutoFixVerdicts) == 0 {
			t.Errorf("lang %s: AutoFixVerdicts is empty", lang)
		}
	}
}

// The two verdict maps must cover the same English verdict keys, or a
// verdict would fall back to English in Persian mode.
func TestVerdictMapsCoverSameKeys(t *testing.T) {
	for k := range en.AutoFixVerdicts {
		if _, ok := fa.AutoFixVerdicts[k]; !ok {
			t.Errorf("fa AutoFixVerdicts missing key %q", k)
		}
	}
	for k := range fa.AutoFixVerdicts {
		if _, ok := en.AutoFixVerdicts[k]; !ok {
			t.Errorf("en AutoFixVerdicts missing key %q", k)
		}
	}
}

// Templates must carry the same number of %s verbs in both languages so
// Sprintf call sites stay correct after a language switch.
func TestTemplateVerbCountsMatch(t *testing.T) {
	ev, fv := reflect.ValueOf(en), reflect.ValueOf(fa)
	typ := ev.Type()
	for i := 0; i < ev.NumField(); i++ {
		if typ.Field(i).Type.Kind() != reflect.String {
			continue
		}
		e, f := ev.Field(i).String(), fv.Field(i).String()
		if strings.Count(e, "%s") != strings.Count(f, "%s") {
			t.Errorf("field %s: en has %d %%s verbs, fa has %d", typ.Field(i).Name, strings.Count(e, "%s"), strings.Count(f, "%s"))
		}
		if strings.Count(e, "%") != strings.Count(e, "%s") || strings.Count(f, "%") != strings.Count(f, "%s") {
			t.Errorf("field %s: stray %% verb (only %%s is supported)", typ.Field(i).Name)
		}
	}
}

func TestParseLang(t *testing.T) {
	cases := []struct {
		in   string
		want Lang
		ok   bool
	}{
		{"fa", FA, true},
		{"fa-IR", FA, true},
		{"prs-AF", FA, true},
		{"en", EN, true},
		{"en-US", EN, true},
		{"", EN, false},
		{"de", EN, false},
	}
	for _, c := range cases {
		got, ok := ParseLang(c.in)
		if got != c.want || ok != c.ok {
			t.Errorf("ParseLang(%q) = %v,%v; want %v,%v", c.in, got, ok, c.want, c.ok)
		}
	}
}

func TestNum(t *testing.T) {
	if got := FA.Num(127); got != "۱۲۷" {
		t.Errorf("FA.Num(127) = %q, want ۱۲۷", got)
	}
	if got := EN.Num(127); got != "127" {
		t.Errorf("EN.Num(127) = %q, want 127", got)
	}
	if got := FA.Num(0); got != "۰" {
		t.Errorf("FA.Num(0) = %q, want ۰", got)
	}
}

func TestSettingsRoundTrip(t *testing.T) {
	dir := t.TempDir()
	if st := LoadSettings(dir); st.Lang != "" {
		t.Fatalf("missing file: Lang = %q, want empty", st.Lang)
	}
	if err := SaveSettings(dir, Settings{Lang: "fa"}); err != nil {
		t.Fatal(err)
	}
	if st := LoadSettings(dir); st.Lang != "fa" {
		t.Fatalf("round trip: Lang = %q, want fa", st.Lang)
	}
	if st := LoadSettings(""); st.Lang != "" {
		t.Fatalf("empty dir: Lang = %q, want empty", st.Lang)
	}
}
