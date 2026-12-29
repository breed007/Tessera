package store

import "testing"

func TestHasStatements(t *testing.T) {
	for body, want := range map[string]bool{
		"":                                 false,
		"-- only a comment\n":              false,
		"-- a\n\n  -- b":                   false,
		"/* block */\n-- line\n":           false,
		"/* multi\nline */":                false,
		"/* unterminated":                  false,
		"SELECT 1;":                        true,
		"-- c\nCREATE TABLE t (x);":        true,
		"/* c */ DELETE FROM t;":           true,
		"/* a */ /* b */\n-- c\nSELECT 2;": true,
	} {
		if got := hasStatements(body); got != want {
			t.Errorf("hasStatements(%q) = %v, want %v", body, got, want)
		}
	}
}
