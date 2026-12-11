package observation

import (
	"os"
	"strconv"
	"strings"
	"testing"
)

// The interface's "high" confidence and ConfidentBand are the same line. If
// one moves without the other, a verdict the port audit keeps out of the band
// could still be shown to an operator as high confidence.
func TestConfidentBandMatchesTheInterface(t *testing.T) {
	b, err := os.ReadFile("../web/assets/ledger.js")
	if err != nil {
		t.Fatal(err)
	}
	want := "conf >= " + strconv.Itoa(ConfidentBand) + " ? \"high\""
	if !strings.Contains(string(b), want) {
		t.Errorf("ledger.js confLabel no longer marks %d as the start of high confidence; update ConfidentBand or confLabel together", ConfidentBand)
	}
	if PortOnlyCap >= ConfidentBand {
		t.Errorf("PortOnlyCap %d is not below ConfidentBand %d", PortOnlyCap, ConfidentBand)
	}
}
