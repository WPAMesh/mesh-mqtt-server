package util

import "testing"

func TestIsNullIsland(t *testing.T) {
	tests := []struct {
		lat, lon float64
		want     bool
	}{
		{0, 0, true},
		{0.01311, 0.01311, true},
		{-0.05, 0.09, true},
		{0.01311, 12.5, false},
		{40.4406, -79.9959, false},
		{0.2, 0.2, false},
	}
	for _, tt := range tests {
		if got := IsNullIsland(tt.lat, tt.lon); got != tt.want {
			t.Errorf("IsNullIsland(%v, %v) = %v, want %v", tt.lat, tt.lon, got, tt.want)
		}
	}
}
