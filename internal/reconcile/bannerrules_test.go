package reconcile

import (
	"slices"
	"testing"
)

// The four banner rules that could not fire while HTTP banners were status
// lines. Each input is a Server header value in the form the product uses to
// name itself:
//
//   - Microsoft-IIS/10.0: IIS's default Server header, as shown in Microsoft's
//     IIS documentation for the removeServerHeader setting.
//   - Mikrotik HttpProxy: the Server header of the RouterOS web proxy, as shown
//     in MikroTik's documentation for /ip proxy.
//   - OpenWrt and Darwin: no vendor-documented default header names them. These
//     cases pin what the rule matches (a header that carries the name, as a
//     build or a CUPS ServerTokens setting that reports the OS produces); they
//     are not evidence that a stock device sends one.
func TestBannerRulesFireOnServerHeaders(t *testing.T) {
	cases := []struct {
		banner, rule, wantOS, wantDev string
	}{
		{"Microsoft-IIS/10.0", "banner:microsoft", "Windows", ""},
		{"Mikrotik HttpProxy", "banner:routeros", "", "router / gateway"},
		{"uhttpd (OpenWrt)", "banner:openwrt", "Linux (OpenWrt)", "router / gateway"},
		{"CUPS/2.3 (Darwin 23.6.0; arm64) IPP/2.1", "banner:darwin", "macOS", ""},
	}
	for _, tc := range cases {
		t.Run(tc.rule, func(t *testing.T) {
			got := inferIdentity(inferInput{banners: []string{tc.banner}})
			if tc.wantOS != "" {
				if got.osGuess != tc.wantOS || !slices.Contains(got.osRules, tc.rule) {
					t.Errorf("os = %q by %v, want %q by %s", got.osGuess, got.osRules, tc.wantOS, tc.rule)
				}
			}
			if tc.wantDev != "" {
				if got.deviceClass != tc.wantDev || !slices.Contains(got.deviceRules, tc.rule) {
					t.Errorf("device = %q by %v, want %q by %s", got.deviceClass, got.deviceRules, tc.wantDev, tc.rule)
				}
			}
		})
	}
}

// What 1.1.2 actually stored for an HTTP port. It names nothing, and nothing
// may be inferred from it.
func TestStatusLineBannerInfersNothing(t *testing.T) {
	got := inferIdentity(inferInput{banners: []string{"HTTP/1.1 200 OK"}})
	if got.osGuess != "" || got.deviceClass != "" {
		t.Errorf("status line inferred os=%q device=%q", got.osGuess, got.deviceClass)
	}
}
