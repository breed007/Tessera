package web

import (
	"io/fs"
	"regexp"
	"sort"
	"strings"
	"testing"
)

// readAssets returns every CSS, JS and HTML file the UI ships, by path.
func readAssets(t *testing.T) map[string]string {
	t.Helper()
	out := map[string]string{}
	err := fs.WalkDir(assets, "assets", func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		if strings.HasSuffix(path, ".css") || strings.HasSuffix(path, ".js") || strings.HasSuffix(path, ".html") {
			b, err := assets.ReadFile(path)
			if err != nil {
				return err
			}
			out[path] = string(b)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return out
}

var (
	varRef  = regexp.MustCompile(`var\(\s*(--[a-zA-Z0-9-]+)`)
	varDecl = regexp.MustCompile(`(--[a-zA-Z0-9-]+)\s*:`)
)

// TestEveryCustomPropertyIsDefined catches a var(--x) that nothing defines.
// The browser does not complain: an undefined custom property makes the whole
// declaration invalid at computed time, so an inline background-color quietly
// becomes transparent. That is how the 1.x --accent and --text references hid
// every device icon once the 2.0 tokens replaced the old palette.
//
// A property counts as defined if any shipped asset declares it: the tokens in
// tokens.css, or a component-local one set in CSS or an inline style string
// (--glaze, --i, --tc and the like).
func TestEveryCustomPropertyIsDefined(t *testing.T) {
	files := readAssets(t)
	declared := map[string]bool{}
	for _, src := range files {
		for _, m := range varDecl.FindAllStringSubmatch(src, -1) {
			declared[m[1]] = true
		}
	}
	var missing []string
	for path, src := range files {
		for _, m := range varRef.FindAllStringSubmatch(src, -1) {
			if !declared[m[1]] {
				missing = append(missing, path+": var("+m[1]+")")
			}
		}
	}
	sort.Strings(missing)
	for _, m := range missing {
		t.Errorf("%s is used but never defined", m)
	}
}

// TestLegacyAliasesStayDefined keeps the 1.x token names working in tokens.css
// until U2–U7 retire the screens that use them; code still landing from
// branches written against 1.x refers to them.
func TestLegacyAliasesStayDefined(t *testing.T) {
	b, err := assets.ReadFile("assets/tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"--accent", "--text", "--bg", "--surface", "--surface-raised", "--hairline", "--muted", "--faint", "--absent", "--warning", "--error", "--accent-dim", "--mono"} {
		if !strings.Contains(string(b), name+":") {
			t.Errorf("tokens.css no longer defines the legacy alias %s", name)
		}
	}
}

// cssRule returns the declarations of the first rule whose selector is sel.
func cssRule(t *testing.T, src, sel string) string {
	t.Helper()
	src = cssComment.ReplaceAllString(src, "")
	for _, blk := range cssBlock.FindAllStringSubmatch(src, -1) {
		if strings.Join(strings.Fields(blk[1]), " ") == sel {
			return blk[2]
		}
	}
	t.Fatalf("no rule %q", sel)
	return ""
}

// TestStateMarksDoNotDependOnColor pins design-2.0 §4: color is never the only
// carrier. Each tile state needs a mark that survives grayscale; this checks
// that the mark is still in the CSS, so a restyle cannot quietly reduce a
// state to a hue or a fade.
func TestStateMarksDoNotDependOnColor(t *testing.T) {
	b, err := assets.ReadFile("assets/components.css")
	if err != nil {
		t.Fatal(err)
	}
	css := string(b)
	for _, c := range []struct{ sel, want, why string }{
		{".tile.stale", "dashed", "stale is a fade plus a dashed edge"},
		{".tile.conflict::before", "var(--mortar)", "conflict is a corner cut back to the mortar"},
		{".tile.conflict::before", "var(--ink)", "the cut is lined in ink so it reads on every glaze"},
		{".tile.excluded", "var(--mortar)", "kept out is a mortar stripe through the tile"},
		{".tile.reserved", "transparent", "reserved is an outline with no fill"},
		{".tile.new", "var(--fresh-keyline)", "new is a double rim"},
		{".tile.free.excluded", "var(--ink-3)", "a free address kept out is a line through the bare bed"},
		{".tile.decoy", "var(--ink-3)", "a decoy has an outlined edge and no glaze"},
		{".tile.decoy::after", "border-radius: 50%", "a decoy carries a ring at its center"},
		{".tile.netedge::after", "content: none", "network and broadcast are empty sockets, not free pin-pricks"},
		{".tile:focus-visible", "outline-offset: 4px", "focus sits outside the selection ring, so a tile can show both"},
	} {
		if !strings.Contains(cssRule(t, css, c.sel), c.want) {
			t.Errorf("%s no longer contains %s: %s", c.sel, c.want, c.why)
		}
	}
}

// TestFocusIsNeverHidden: keyboard focus is the 2 px ink ring everywhere. A
// rule that turns the outline off and signals focus with a 1 px border change
// is too faint to meet the bar.
func TestFocusIsNeverHidden(t *testing.T) {
	re := regexp.MustCompile(`outline:\s*(none|0)\b`)
	for path, src := range readAssets(t) {
		if !strings.HasSuffix(path, ".css") {
			continue
		}
		if loc := re.FindStringIndex(src); loc != nil {
			line := strings.Count(src[:loc[0]], "\n") + 1
			t.Errorf("%s:%d turns the focus outline off", path, line)
		}
	}
}

// TestCinnabarOnlyMarksConflictsAndFindings pins design-2.0 §4 and §8 for the
// 2.0 components and the shell: cinnabar appears in the conflict chip and the
// finding marker and nowhere else. (style.css still uses it for 1.x errors,
// destructive actions and severity; those are U1 deferrals that go with the
// screens U5-U7 redesign. U2 took the "new" pill off it.)
func TestCinnabarOnlyMarksConflictsAndFindings(t *testing.T) {
	allowed := map[string]bool{".tile.conflict::before": true, ".finding": true}
	for _, path := range []string{"assets/components.css", "assets/shell.css"} {
		b, err := assets.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		css := cssComment.ReplaceAllString(string(b), "")
		for _, blk := range cssBlock.FindAllStringSubmatch(css, -1) {
			sel := strings.Join(strings.Fields(blk[1]), " ")
			if strings.Contains(blk[2], "var(--risk") && !allowed[sel] {
				t.Errorf("%s: %s uses cinnabar; it is reserved for conflicts and findings", path, sel)
			}
		}
	}
	// The 1.x "new" pill sits beside every device in All devices; it was
	// the deferral U2 owns.
	b, err := assets.ReadFile("assets/style.css")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(cssRule(t, string(b), ".pill.no"), "var(--risk") {
		t.Error(".pill.no (the new pill) uses cinnabar")
	}
}
