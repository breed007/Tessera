package web

import (
	"fmt"
	"math"
	"regexp"
	"strconv"
	"strings"
	"testing"
)

// The contrast bar from docs/design-2.0.md §4: text meets WCAG AA (4.5:1) and
// tile edges and state marks meet 3:1 against the mortar, in both themes. This
// test reads the shipped tokens.css rather than a copy of the values, so a
// token change that breaks the bar fails here. Run with -v for the full table.

var (
	cssComment = regexp.MustCompile(`(?s)/\*.*?\*/`)
	cssBlock   = regexp.MustCompile(`([^{}]+)\{([^{}]*)\}`)
	cssDecl    = regexp.MustCompile(`(--[a-z0-9-]+)\s*:\s*([^;]+);`)
	cssRGBA    = regexp.MustCompile(`^rgb\((\d+) (\d+) (\d+) / ([0-9.]+)\)$`)
)

type rgb [3]float64

func parseHex(t *testing.T, s string) rgb {
	t.Helper()
	s = strings.TrimSpace(s)
	if len(s) != 7 || s[0] != '#' {
		t.Fatalf("not a #rrggbb color: %q", s)
	}
	var c rgb
	for i := 0; i < 3; i++ {
		v, err := strconv.ParseUint(s[1+2*i:3+2*i], 16, 8)
		if err != nil {
			t.Fatalf("bad color %q: %v", s, err)
		}
		c[i] = float64(v)
	}
	return c
}

// over composites top at alpha a onto base, as the browser paints an
// rgb(… / a) layer over an opaque color.
func over(top rgb, a float64, base rgb) rgb {
	var c rgb
	for i := range c {
		c[i] = math.Round(top[i]*a + base[i]*(1-a))
	}
	return c
}

// mix is CSS color-mix(in srgb, a p, b): interpolation of the encoded values.
func mix(a rgb, p float64, b rgb) rgb {
	var c rgb
	for i := range c {
		c[i] = math.Round(a[i]*p + b[i]*(1-p))
	}
	return c
}

func luminance(c rgb) float64 {
	w := [3]float64{0.2126, 0.7152, 0.0722}
	l := 0.0
	for i, v := range c {
		v /= 255
		if v <= 0.03928 {
			v /= 12.92
		} else {
			v = math.Pow((v+0.055)/1.055, 2.4)
		}
		l += w[i] * v
	}
	return l
}

func ratio(a, b rgb) float64 {
	x, y := luminance(a), luminance(b)
	if x < y {
		x, y = y, x
	}
	return (x + 0.05) / (y + 0.05)
}

// themeBlocks returns the declarations of the light block, the System dark
// block (inside the prefers-color-scheme media query) and the explicit dark
// block, keyed by custom property name.
func themeBlocks(t *testing.T) (light, sysDark, dark map[string]string) {
	t.Helper()
	b, err := assets.ReadFile("assets/tokens.css")
	if err != nil {
		t.Fatal(err)
	}
	css := cssComment.ReplaceAllString(string(b), "")
	decls := func(body string) map[string]string {
		m := map[string]string{}
		for _, d := range cssDecl.FindAllStringSubmatch(body, -1) {
			m[d[1]] = strings.TrimSpace(d[2])
		}
		return m
	}
	for _, blk := range cssBlock.FindAllStringSubmatch(css, -1) {
		sel := strings.Join(strings.Fields(blk[1]), " ")
		switch sel {
		case `:root, [data-theme="light"]`:
			light = decls(blk[2])
		case `:root:not([data-theme="light"])`:
			sysDark = decls(blk[2])
		case `[data-theme="dark"]`:
			dark = decls(blk[2])
		}
	}
	if light == nil || sysDark == nil || dark == nil {
		t.Fatalf("tokens.css: theme blocks not found (light=%v system-dark=%v dark=%v)", light != nil, sysDark != nil, dark != nil)
	}
	return light, sysDark, dark
}

func TestThemeBlocksAgree(t *testing.T) {
	light, sysDark, dark := themeBlocks(t)
	for k, v := range dark {
		if sysDark[k] != v {
			t.Errorf("dark %s: explicit %q, System %q; the two dark blocks must match", k, v, sysDark[k])
		}
	}
	for k := range sysDark {
		if _, ok := dark[k]; !ok {
			t.Errorf("dark %s is set for System but not for the explicit dark theme", k)
		}
	}
	// Every token a theme sets must be set by the other, or a forced subtree
	// would inherit the wrong theme's value for it.
	for k := range light {
		if _, ok := dark[k]; !ok {
			t.Errorf("%s is set for light but not for dark", k)
		}
	}
	for k := range dark {
		if _, ok := light[k]; !ok {
			t.Errorf("%s is set for dark but not for light", k)
		}
	}
}

var glazes = []struct{ token, name string }{
	{"--t-infra", "lapis"}, {"--t-compute", "verdigris"}, {"--t-personal", "ochre"},
	{"--t-media", "porphyry"}, {"--t-things", "olive"}, {"--t-periph", "umber"},
	{"--t-unknown", "stone"},
}

func TestTokenContrast(t *testing.T) {
	light, _, dark := themeBlocks(t)
	stale := 0.55 // --stale in tokens.css; checked below so the two cannot drift
	if b, _ := assets.ReadFile("assets/tokens.css"); !strings.Contains(string(b), "--stale: 55%;") {
		t.Fatal("tokens.css --stale is no longer 55%; update the value used here")
	}

	for _, theme := range []struct {
		name string
		v    map[string]string
	}{{"light", light}, {"dark", dark}} {
		col := func(tok string) rgb { return parseHex(t, theme.v[tok]) }
		check := func(kind, what string, got, min float64) {
			status := "pass"
			if got < min {
				status = "FAIL"
				t.Errorf("%s %s: %s %.2f:1, want at least %.1f:1", theme.name, kind, what, got, min)
			}
			t.Logf("%-5s  %-4s  %-7s %-44s %5.2f:1 (min %.1f)", theme.name, status, kind, what, got, min)
		}

		// Text: AA on every ground text is set on.
		for _, fg := range []string{"--ink", "--ink-2", "--risk-text"} {
			for _, bg := range []string{"--mortar", "--bed", "--raised"} {
				check("text", fg+" on "+bg, ratio(col(fg), col(bg)), 4.5)
			}
		}
		check("text", "--bed on --ink (primary button)", ratio(col("--bed"), col("--ink")), 4.5)

		// Marks and control edges.
		mortar := col("--mortar")
		check("mark", "--ink-3 vs --mortar (pin-prick, outline)", ratio(col("--ink-3"), mortar), 3)
		check("mark", "--ink-3 vs --bed (control edge)", ratio(col("--ink-3"), col("--bed")), 3)
		check("mark", "--ink vs --mortar (focus, selected)", ratio(col("--ink"), mortar), 3)
		// The decoy: a bed-colored tile with an --ink-3 edge against the
		// mortar and an --ink ring on the bed (components.css). The free
		// cut is an --ink-3 line on the mortar, the pin-prick pair above.
		check("mark", "--ink-3 vs --mortar (decoy edge)", ratio(col("--ink-3"), mortar), 3)
		check("mark", "--ink vs --bed (decoy ring)", ratio(col("--ink"), col("--bed")), 3)

		m := cssRGBA.FindStringSubmatch(theme.v["--tile-edge"])
		if m == nil {
			t.Fatalf("%s --tile-edge %q is not rgb(r g b / a)", theme.name, theme.v["--tile-edge"])
		}
		var edge rgb
		for i := 0; i < 3; i++ {
			edge[i], _ = strconv.ParseFloat(m[1+i], 64)
		}
		alpha, _ := strconv.ParseFloat(m[4], 64)

		fresh, key := col("--fresh"), col("--fresh-keyline")
		for _, g := range glazes {
			glaze := col(g.token)
			check("edge", g.name+" tile edge vs mortar", ratio(over(edge, alpha, glaze), mortar), 3)
			staleFill := mix(glaze, stale, mortar)
			check("edge", g.name+" stale tile edge vs mortar", ratio(over(edge, alpha, staleFill), mortar), 3)
			// The new rim is two rings, fresh outside and keyline inside; one of
			// the two must stand out from the glaze it sits on.
			rim := math.Max(ratio(fresh, glaze), ratio(key, glaze))
			check("mark", fmt.Sprintf("%s new rim vs glaze", g.name), rim, 3)
			// The conflict chip is the corner cut back to the mortar and lined
			// in ink (components.css). It is judged against the glaze it sits
			// on, not the mortar around the tile: the old cinnabar triangle
			// passed against the mortar and fell to 1.1:1 against the glazes.
			chip := math.Max(ratio(mortar, glaze), ratio(col("--ink"), glaze))
			check("mark", fmt.Sprintf("%s conflict chip vs glaze", g.name), chip, 3)
		}
		// Stone's dot (components.css): --fresh on the full glaze, --ink on
		// the faded one.
		stone := col("--t-unknown")
		check("mark", "stone dot (--fresh) vs stone", ratio(fresh, stone), 3)
		check("mark", "stone dot (--ink) vs faded stone", ratio(col("--ink"), mix(stone, stale, mortar)), 3)
		// A reserved tile has no fill; its dot sits on the mortar.
		check("mark", "stone dot (--ink) vs reserved stone (mortar)", ratio(col("--ink"), mortar), 3)
	}
}
