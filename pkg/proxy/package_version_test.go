package proxy

import "testing"

func TestComparePackageVersion(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"Facebook.Muse_6.36.100.0_x64__8xx8rvfyw5nnt", "Facebook.Muse_6.27.0.0_x64__8xx8rvfyw5nnt", 1},
		{"Facebook.Muse_6.27.0.0_x64__x", "Facebook.Muse_6.36.100.0_x64__x", -1},
		{"Facebook.Muse_6.36.100.0_x64__x", "Facebook.Muse_6.36.100.0_x64__x", 0},
		{"Facebook.Muse_6.100.0.0_x64__x", "Facebook.Muse_6.36.100.0_x64__x", 1}, // numeric, not lexical
	}
	for _, c := range cases {
		if got := comparePackageVersion(c.a, c.b); got != c.want {
			t.Errorf("comparePackageVersion(%q,%q)=%d want %d", c.a, c.b, got, c.want)
		}
	}
}
