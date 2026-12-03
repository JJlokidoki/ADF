package main

import (
	"testing"
	"time"
)

func TestAgoString(t *testing.T) {
	tests := []struct {
		d    time.Duration
		want string
	}{
		{5 * time.Second, "5s"},
		{59 * time.Second, "59s"},
		{time.Minute, "1m"},
		{17*time.Minute + 30*time.Second, "17m"},
		{time.Hour, "1h0m"},
		{3*time.Hour + 12*time.Minute, "3h12m"},
	}

	for _, tt := range tests {
		if got := agoString(tt.d); got != tt.want {
			t.Errorf("agoString(%v) = %q, want %q", tt.d, got, tt.want)
		}
	}
}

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
