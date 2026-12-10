// Package naming holds the rules that decide how a vendor or model name is
// shown (2.0 E5). They run in the reconciler, on the in-memory copy of each
// value, so the observation log keeps exactly what a collector reported and
// `tessera diff` sees every effect of a rule change as a moved display field.
//
// The rules are deliberately small and string-only. Each one answers a
// question a reader of the device list would otherwise answer wrongly:
//
//   - Vendor: "Example Networks, Inc." and "Example Networks" are one company.
//   - IsComponent: "Example Semiconductor ESP" is the chip inside the device,
//     not the device.
//   - LessSpecific: "Widget 4K" is a vaguer statement than
//     "Widget 4K (3rd generation)", so it must not replace it.
package naming

import (
	"strings"
	"unicode"
	"unicode/utf8"
)

// Vendor returns a company name with its trailing legal-form suffixes
// removed: "Example Networks, Inc." becomes "Example Networks", and
// "Example Electronics Co.,Ltd" becomes "Example Electronics". Suffixes are
// removed only from the end, one at a time, so "Co., Ltd." goes in two steps,
// and never down to nothing: a name that is only a suffix is returned as
// given. Separators and connectors left dangling by a removal (a trailing
// comma, "&" or "-") go with it, so the German "Example GmbH & Co. KG" loses
// "KG", "Co." and the "&" between them as a unit, and then "GmbH". Anything
// that is not a suffix, including a parenthesized jurisdiction such as
// "(Example Region)" or an "&" inside a name ("Example & Example"), is kept.
// Any Unicode space, including a non-breaking one, separates words.
func Vendor(name string) string {
	s := strings.TrimFunc(name, unicode.IsSpace)
	if onlySuffixes(s) {
		return s
	}
	s = trimDangling(s)
	for {
		head, tail := lastWord(s)
		if head == "" || !legalSuffix[suffixKey(tail)] {
			return s
		}
		s = trimDangling(head)
	}
}

// isSep reports whether r separates words in a company name.
func isSep(r rune) bool { return unicode.IsSpace(r) || r == ',' }

// connector is a word that joins a name to a legal form ("GmbH & Co. KG") and
// means nothing once the form is gone.
func connector(w string) bool { return w == "&" || w == "-" }

// trimDangling removes trailing separators and connector words.
func trimDangling(s string) string {
	for {
		s = strings.TrimRightFunc(s, isSep)
		head, tail := lastWord(s)
		if head == "" || !connector(tail) {
			return s
		}
		s = head
	}
}

// onlySuffixes reports whether every word of s is a legal suffix or a
// connector (or s has no words), in which case there is no name left to show
// without them.
func onlySuffixes(s string) bool {
	for _, w := range strings.FieldsFunc(s, isSep) {
		if !legalSuffix[suffixKey(w)] && !connector(w) {
			return false
		}
	}
	return true
}

// lastWord splits s before its final word, where words are separated by
// spaces or commas. "Example Co.,Ltd" splits as ("Example Co.,", "Ltd").
func lastWord(s string) (head, tail string) {
	i := strings.LastIndexFunc(s, isSep)
	if i < 0 {
		return "", s
	}
	_, size := utf8.DecodeRuneInString(s[i:])
	return s[:i+size], s[i+size:]
}

// suffixKey folds a word for the suffix lookup: lower case, periods dropped.
// "L.L.C." and "llc" are the same key.
func suffixKey(w string) string {
	return strings.ReplaceAll(strings.ToLower(strings.TrimSpace(w)), ".", "")
}

// legalSuffix is the set of legal-form words removed from the end of a vendor
// name, keyed by suffixKey. The abbreviations are those in the ISO 20275
// Entity Legal Forms code list published by GLEIF (see NOTICE.md), limited to
// forms that turn up in the IEEE OUI registry's company names. Short forms
// that are also ordinary words ("AS", "SA", "SE") are safe here because only a
// trailing word is ever removed, and never the last remaining one.
var legalSuffix = map[string]bool{
	// English-language forms.
	"inc": true, "incorporated": true,
	"corp": true, "corporation": true,
	"co": true, "company": true,
	"ltd": true, "limited": true,
	"llc": true, "plc": true, "lp": true, "llp": true,
	"pte": true, "pty": true, "pvt": true,
	// European forms.
	"gmbh": true, "ag": true, "kg": true, "se": true,
	"sa": true, "sas": true, "sarl": true, "srl": true, "spa": true, "sl": true,
	"bv": true, "nv": true,
	"ab": true, "as": true, "a/s": true, "oy": true, "oyj": true,
	// Latin American forms.
	"ltda": true,
}

// IsComponent reports whether a model value names a component rather than the
// device it is built into: its first words are the name of a company whose
// products are chips or radio modules (componentMakers). A device built around
// a Wi-Fi module carries the module maker's OUI, and fingerprint databases
// keyed on that OUI name the module. Shown on the hardware line, that reads as
// the device's identity, and it is not one.
func IsComponent(model string) bool {
	words := tokens(Vendor(model))
	for _, maker := range componentMakers {
		mw := tokens(maker)
		if len(mw) > 0 && len(words) >= len(mw) && equalTokens(words[:len(mw)], mw) {
			return true
		}
	}
	return false
}

// LessSpecific reports whether candidate is a less specific form of current:
// the same name with words left out, so that replacing current with it would
// lose information and gain none.
//
// Both values are split into words: maximal runs of letters and digits,
// compared without regard to case. candidate is less specific when it has
// fewer words than current and its words appear in current in the same order,
// possibly with other words between them. That covers:
//
//   - a dropped qualifier: "Widget 4K" against "Widget 4K (3rd generation)";
//   - a dropped brand: "Widget Pro" against "Example Widget Pro";
//   - both at once, in any spelling of case and punctuation: "widget-4k"
//     against "Example Widget 4K (3rd generation)".
//
// Words are matched whole, which is what keeps a different model from being
// blocked: "Phone 7" is not a less specific form of "Phone 7a", and
// "Widget HD" is not one of "Widget 4K". Two values with the same words
// ("Widget 4k" and "Widget 4K") are not less specific than each other; the
// usual ranking decides between them. A candidate with no words at all is
// never less specific; it carries nothing to compare.
//
// The relation is strict (a value is never less specific than itself) and
// transitive, so a caller that keeps moving to a more specific value always
// stops.
//
// What this cannot tell apart is a product line whose models differ only by an
// added word ("Speaker One" and "Speaker One SL"). On one device the longer
// name is kept. That is the rule working as written: the alternative is a
// value that changes with the order collectors happen to report in.
func LessSpecific(candidate, current string) bool {
	c, w := tokens(candidate), tokens(current)
	if len(c) == 0 || len(c) >= len(w) {
		return false
	}
	i := 0
	for _, t := range w {
		if i < len(c) && c[i] == t {
			i++
		}
	}
	return i == len(c)
}

// tokens splits s into lower-case runs of letters and digits.
func tokens(s string) []string {
	return strings.FieldsFunc(strings.ToLower(s), func(r rune) bool {
		return !unicode.IsLetter(r) && !unicode.IsDigit(r)
	})
}

func equalTokens(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}
