package routes

import (
	"strings"
	"testing"
)

func TestNormalizeObserverKey(t *testing.T) {
	key := strings.Repeat("ab", 32)
	want := strings.ToUpper(key)
	for _, in := range []string{key, want, "  " + key + "\n", "v1_" + key, "V1_" + want} {
		got, ok := normalizeObserverKey(in)
		if !ok || got != want {
			t.Errorf("normalizeObserverKey(%q) = %q, %v; want %q, true", in, got, ok, want)
		}
	}
	for _, in := range []string{"", "v1_", key[:62], key + "00", strings.Repeat("zz", 32)} {
		if _, ok := normalizeObserverKey(in); ok {
			t.Errorf("normalizeObserverKey(%q) accepted a bad key", in)
		}
	}
}
