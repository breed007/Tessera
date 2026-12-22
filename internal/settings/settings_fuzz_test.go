package settings

import (
	"context"
	"io"
	"log/slog"
	"testing"

	"github.com/breed007/Tessera/internal/config"
	"github.com/breed007/Tessera/internal/secret"
)

// FuzzEffective decodes arbitrary stored settings, as a restored backup or a
// hand-edited database could hold. It must never panic or fail: a value it
// cannot use is logged and skipped. Seeds are synthetic (RFC 5737).
func FuzzEffective(f *testing.F) {
	for _, s := range []string{
		`{}`,
		`{"unifi":{"enabled":true,"base_url":"https://192.0.2.1","verify_tls":true}}`,
		`{"unifi":{"verify_tls":"no"}}`,
		`{"proxmox_instances":[{"base_url":"https://198.51.100.2:8006","verify_tls":1}]}`,
		`{"proxmox_instances":"x","active_probe":{"enabled":"on"}}`,
		`not json`, `null`, `[]`,
	} {
		f.Add(s)
	}
	// Effective logs every value it skips; keep the fuzzer's output readable.
	prev := slog.Default()
	slog.SetDefault(slog.New(slog.NewTextHandler(io.Discard, nil)))
	f.Cleanup(func() { slog.SetDefault(prev) })
	cipher, err := secret.New(secret.GenerateKey())
	if err != nil {
		f.Fatal(err)
	}
	f.Fuzz(func(t *testing.T, raw string) {
		svc := New(memStore{keyConfig: raw}, cipher)
		base := config.Default()
		if _, err := svc.Effective(context.Background(), base); err != nil {
			t.Fatal(err)
		}
		_, _, _ = svc.Current(context.Background(), base)
	})
}
