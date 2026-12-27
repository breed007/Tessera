package api

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/url"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/account"
	"github.com/breed007/Tessera/internal/secret"
)

// Tests sign administrators in through both steps, as the server requires.
// A shared clock moves one TOTP step forward for each code a helper answers,
// so repeated sign-ins never trip the replay guard and nothing waits.

var (
	tsOffset  atomic.Int64 // TOTP steps the test clock is ahead of real time
	tsCipher  *secret.Cipher
	tsMu      sync.Mutex
	tsSecrets = map[string]string{} // "<manager or server>/<user>" → TOTP secret
)

func init() { tsCipher, _ = secret.New(secret.GenerateKey()) }

func testNow() time.Time { return time.Now().Add(time.Duration(tsOffset.Load()) * 30 * time.Second) }

// nextCode moves the test clock one step and returns the code for it.
func nextCode(t *testing.T, sec string) string {
	t.Helper()
	tsOffset.Add(1)
	c, err := account.TOTPCode(sec, testNow())
	if err != nil {
		t.Fatal(err)
	}
	return c
}

// prepTwoStep gives a manager the test cipher and clock, once: setting them
// again while a server reads them would be a data race.
func prepTwoStep(m *account.Manager) *account.Manager {
	if _, done := prepped.LoadOrStore(m, true); !done {
		m.SetCipher(tsCipher)
		m.SetClock(testNow)
	}
	return m
}

var prepped sync.Map

func secretKey(owner any, name string) string {
	b, _ := json.Marshal([]any{owner, name})
	return string(b)
}

func rememberSecret(owner any, name, sec string) {
	tsMu.Lock()
	defer tsMu.Unlock()
	tsSecrets[secretKey(owner, name)] = sec
}

func knownSecret(owner any, name string) string {
	tsMu.Lock()
	defer tsMu.Unlock()
	return tsSecrets[secretKey(owner, name)]
}

// signInFull signs in through both steps and returns the session token,
// setting up the authenticator first when the account has to.
func signInFull(t *testing.T, m *account.Manager, name, pass string) string {
	t.Helper()
	prepTwoStep(m)
	ctx := context.Background()
	owner := managerID(m)
	res, err := m.SignIn(ctx, name, pass)
	if err != nil {
		t.Fatalf("sign in %s: %v", name, err)
	}
	switch res.Next {
	case "":
		return res.Token
	case account.StepEnroll:
		e, err := m.StartEnroll(ctx, res.Challenge)
		if err != nil {
			t.Fatalf("enroll %s: %v", name, err)
		}
		rememberSecret(owner, name, e.Secret)
		done, err := m.ConfirmEnroll(ctx, res.Challenge, nextCode(t, e.Secret))
		if err != nil {
			t.Fatalf("confirm %s: %v", name, err)
		}
		return done.Token
	default:
		sec := knownSecret(owner, name)
		done, err := m.SubmitCode(ctx, res.Challenge, nextCode(t, sec))
		if err != nil {
			t.Fatalf("code %s: %v", name, err)
		}
		return done.Token
	}
}

var (
	managerIDs   sync.Map
	managerCount atomic.Int64
)

func managerID(m *account.Manager) int64 {
	v, _ := managerIDs.LoadOrStore(m, managerCount.Add(1))
	return v.(int64)
}

// postJSON posts a JSON body with the client and decodes the JSON answer.
func postJSON(t *testing.T, c *http.Client, url string, body any) (int, map[string]any) {
	t.Helper()
	b, _ := json.Marshal(body)
	r, err := c.Post(url, "application/json", bytes.NewReader(b))
	if err != nil {
		t.Fatal(err)
	}
	defer r.Body.Close()
	out := map[string]any{}
	_ = json.NewDecoder(r.Body).Decode(&out)
	return r.StatusCode, out
}

// httpSecondStep finishes a sign-in over HTTP after the password step
// answered with a second step, as the sign-in page does.
func httpSecondStep(t *testing.T, c *http.Client, base, name string, first map[string]any) {
	t.Helper()
	switch first["second_step"] {
	case nil:
		return
	case "enroll":
		code, e := postJSON(t, c, base+"/api/login/enroll", map[string]any{})
		if code != 200 {
			t.Fatalf("enroll %s → %d %v", name, code, e)
		}
		sec := e["secret"].(string)
		rememberSecret(base, name, sec)
		if code, out := postJSON(t, c, base+"/api/login/enroll/confirm", map[string]string{"code": nextCode(t, sec)}); code != 200 {
			t.Fatalf("confirm %s → %d %v", name, code, out)
		}
	case "code":
		if code, out := postJSON(t, c, base+"/api/login/code", map[string]string{"code": nextCode(t, knownSecret(base, name))}); code != 200 {
			t.Fatalf("code %s → %d %v", name, code, out)
		}
	}
}

func mustURL(s string) *url.URL {
	u, err := url.Parse(s)
	if err != nil {
		panic(err)
	}
	return u
}

func decodeJSON(r *http.Response, v any) error {
	defer r.Body.Close()
	return json.NewDecoder(r.Body).Decode(v)
}

func readAll(r *http.Response) string {
	defer r.Body.Close()
	b, _ := io.ReadAll(r.Body)
	return string(b)
}

func jsonField(body, key string) string {
	m := map[string]any{}
	_ = json.Unmarshal([]byte(body), &m)
	s, _ := m[key].(string)
	return s
}
