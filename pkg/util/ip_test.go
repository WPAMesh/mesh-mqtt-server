package util

import "testing"

func TestHostIP(t *testing.T) {
	cases := map[string]string{
		"203.0.113.5:40312":  "203.0.113.5",
		"203.0.113.5":        "203.0.113.5",
		"[2001:db8::1]:1883": "2001:db8::1",
		"2001:0db8:0:0::1":   "2001:db8::1",
		"::ffff:203.0.113.5": "203.0.113.5",
		"not-an-ip":          "",
		"":                   "",
	}
	for in, want := range cases {
		if got := HostIP(in); got != want {
			t.Errorf("HostIP(%q) = %q, want %q", in, got, want)
		}
	}
}
