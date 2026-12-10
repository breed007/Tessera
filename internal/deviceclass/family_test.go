package deviceclass

import "testing"

// Every class in the vocabulary has a family, so a new class cannot reach the
// mosaic as an unglazed tile by accident.
func TestEveryClassHasAFamily(t *testing.T) {
	for _, c := range All() {
		if _, ok := families[c]; !ok {
			t.Errorf("class %q has no mosaic family", c)
		}
	}
	for c := range families {
		if !IsCanonical(c) {
			t.Errorf("family table names %q, which is not in the vocabulary", c)
		}
	}
}

func TestFamilyOf(t *testing.T) {
	for in, want := range map[string]Family{
		"switch":         FamilyInfra,
		"NAS":            FamilyCompute,
		"nas":            FamilyCompute,
		"mobile device":  FamilyPersonal,
		"smart display":  FamilyMedia,
		"VoIP device":    FamilyThings,
		"camera":         FamilyPeriph,
		"decoy":          FamilyDecoy,
		"honeypot":       FamilyDecoy,
		"":               FamilyUnknown,
		"flux capacitor": FamilyUnknown,
	} {
		if got := FamilyOf(in); got != want {
			t.Errorf("FamilyOf(%q) = %q, want %q", in, got, want)
		}
	}
}
