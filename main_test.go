package main

import "testing"

func TestRoundsWord(t *testing.T) {
	tests := []struct {
		n    int
		want string
	}{
		{1, "раунд"},
		{2, "раунда"},
		{3, "раунда"},
		{4, "раунда"},
		{5, "раундов"},
		{8, "раундов"},
		{11, "раундов"},
		{12, "раундов"},
		{14, "раундов"},
		{21, "раунд"},
		{22, "раунда"},
		{100, "раундов"},
	}

	for _, tt := range tests {
		if got := roundsWord(tt.n); got != tt.want {
			t.Errorf("roundsWord(%d) = %q, want %q", tt.n, got, tt.want)
		}
	}
}
