package devicelist

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"time"

	"github.com/breed007/Tessera/internal/redact"
)

// FileName is the cached copy's name in the data directory.
const FileName = "unifi-device-list.json"

// Refresh cadence: the list is fetched when the cached copy is older than
// MaxAge, checked every CheckEvery, so at most once a week while it succeeds
// and at most once a day while it fails.
const (
	MaxAge     = 7 * 24 * time.Hour
	CheckEvery = 24 * time.Hour
	fetchLimit = 60 * time.Second
)

// Source keeps the downloaded list: the cached copy at Path, refreshed from
// URL. Only an operator's opt-in creates one (see app).
type Source struct {
	URL    string
	Path   string
	Client *http.Client // nil: a client with TLS verification and a timeout
	Max    int64        // 0: MaxBytes
	Now    func() time.Time
	Log    *slog.Logger
}

// NewSource is the production source: Ubiquiti's URL, cached in dataDir.
func NewSource(dataDir string, log *slog.Logger) *Source {
	return &Source{URL: URL, Path: filepath.Join(dataDir, FileName), Log: log}
}

func (s *Source) max() int64 {
	if s.Max > 0 {
		return s.Max
	}
	return MaxBytes
}

func (s *Source) now() time.Time {
	if s.Now != nil {
		return s.Now()
	}
	return time.Now()
}

func (s *Source) client() *http.Client {
	if s.Client != nil {
		return s.Client
	}
	// The default transport verifies TLS; the list is public and has no
	// reason to come from a host with a bad certificate.
	return &http.Client{Timeout: fetchLimit}
}

// LoadCached reads the cached copy, if any, and makes it the list in use.
// A missing copy is not an error; a damaged one is reported and left alone,
// and the next refresh replaces it.
func (s *Source) LoadCached() error {
	f, err := os.Open(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return fmt.Errorf("devicelist: open the cached copy: %w", err)
	}
	defer f.Close()
	l, err := Parse(f, s.max())
	if err != nil {
		return fmt.Errorf("devicelist: the cached copy: %w", err)
	}
	Use(l)
	return nil
}

// stale reports whether the cached copy is missing or older than MaxAge.
func (s *Source) stale() bool {
	fi, err := os.Stat(s.Path)
	if err != nil {
		return true
	}
	return s.now().Sub(fi.ModTime()) >= MaxAge
}

// Refresh downloads the list when the cached copy is stale. A download that
// fails, is too large or is not a list changes nothing: the last good copy
// stays on disk and in use. Errors never quote the URL.
func (s *Source) Refresh(ctx context.Context) (fetched bool, err error) {
	if !s.stale() && Active() != nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, fetchLimit)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, s.URL, nil)
	if err != nil {
		return false, errors.New("devicelist: the download address is not valid")
	}
	req.Header.Set("Accept", "application/json")
	resp, err := s.client().Do(req)
	if err != nil {
		// The client's error quotes the URL; keep only what went wrong.
		inner := errors.Unwrap(err)
		if inner == nil {
			inner = err
		}
		var op *net.OpError
		if errors.As(inner, &op) && op.Err != nil {
			inner = op.Err // "connection refused", without the address
		}
		return false, redact.Error(fmt.Errorf("devicelist: download: %w", inner))
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return false, fmt.Errorf("devicelist: download: HTTP %d", resp.StatusCode)
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, s.max()+1))
	if err != nil {
		return false, redact.Error(fmt.Errorf("devicelist: download: %w", err))
	}
	l, err := Parse(bytes.NewReader(raw), s.max())
	if err != nil {
		return false, err
	}
	if err := writeAtomic(s.Path, raw); err != nil {
		return false, err
	}
	Use(l)
	return true, nil
}

// Run loads the cached copy and keeps it fresh until ctx ends.
func (s *Source) Run(ctx context.Context) {
	log := s.Log
	if log == nil {
		log = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if err := s.LoadCached(); err != nil {
		log.Warn("unifi device list: could not read the cached copy; downloading a new one", "err", err)
	}
	check := func() {
		if fetched, err := s.Refresh(ctx); err != nil {
			log.Warn("unifi device list: refresh failed; keeping the last good copy", "err", err, "have_copy", Active() != nil)
		} else if fetched {
			log.Info("unifi device list: downloaded", "models", Active().Len())
		}
	}
	check()
	t := time.NewTicker(CheckEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C:
			check()
		}
	}
}

// Disable is the download turned off: no list in use, and the cached copy,
// which is Ubiquiti's data, removed from the data directory.
func Disable(dataDir string) error {
	Use(nil)
	err := os.Remove(filepath.Join(dataDir, FileName))
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return fmt.Errorf("devicelist: remove the cached copy: %w", err)
	}
	return nil
}

// writeAtomic replaces path with data, so a crash leaves the old copy or the
// new one, never half of either.
func writeAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".devicelist-*")
	if err != nil {
		return fmt.Errorf("devicelist: save: %w", err)
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return fmt.Errorf("devicelist: save: %w", err)
	}
	if err := tmp.Chmod(0o640); err != nil {
		tmp.Close()
		return fmt.Errorf("devicelist: save: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("devicelist: save: %w", err)
	}
	if err := os.Rename(tmp.Name(), path); err != nil {
		return fmt.Errorf("devicelist: save: %w", err)
	}
	return nil
}
