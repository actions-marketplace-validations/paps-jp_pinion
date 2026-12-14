// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paps-jp/pinion/plugins/kms-sakura/internal/sakuramock"
	"github.com/paps-jp/pinion/sdk/go/plugin"
)

// Made-up identifiers. The secrets are marked so a test can look for them
// in errors and output.
const (
	keyA, keyB  = "110000000001", "110000000002"
	principalID = "113000000009"
	kid         = "kid-0001"
	apiToken    = "00000000-aaaa-bbbb-cccc-000000000000"
	apiSecret   = "SECRETMARKERsecretmarkerSECRETMARKER"
)

var testRSA = sync.OnceValue(func() *rsa.PrivateKey {
	k, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		panic(err)
	}
	return k
})

func pkcs8PEM(t testing.TB, k any) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(k)
	if err != nil {
		t.Fatal(err)
	}
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// newMock starts a mock API with two keys and both kinds of credentials.
func newMock(t testing.TB) *sakuramock.Server {
	t.Helper()
	m := sakuramock.New()
	t.Cleanup(m.Close)
	m.AddKey(keyA)
	m.AddKey(keyB)
	m.AddAPIKey(apiToken, apiSecret)
	m.AddServicePrincipalKey(principalID, kid, &testRSA().PublicKey)
	return m
}

// principalEnv and apiKeyEnv are the settings for the mock.
func principalEnv(t testing.TB, m *sakuramock.Server) map[string]string {
	return map[string]string{envKeyID: keyA, envEndpoint: m.APIURL(), envTokenURL: m.TokenURL(),
		envSPID: principalID, envSPKeyID: kid, envSPKey: pkcs8PEM(t, testRSA())}
}

func apiKeyEnv(m *sakuramock.Server) map[string]string {
	return map[string]string{envKeyID: keyA, envEndpoint: m.APIURL(), envToken: apiToken, envSecret: apiSecret}
}

func with(env map[string]string, kv ...string) map[string]string {
	out := map[string]string{}
	for k, v := range env {
		out[k] = v
	}
	for i := 0; i+1 < len(kv); i += 2 {
		out[kv[i]] = kv[i+1]
	}
	return out
}

func getter(env map[string]string) func(string) string {
	return func(k string) string { return env[k] }
}

// start builds a service from settings, with short waits between retries
// and no data directory.
func start(t testing.TB, env map[string]string) *service {
	t.Helper()
	return startIn(t, env, "")
}

func startIn(t testing.TB, env map[string]string, dataDir string) *service {
	t.Helper()
	cfg, err := loadConfig(getter(env), os.ReadFile)
	if err != nil {
		t.Fatalf("loadConfig: %v", err)
	}
	s := newService(cfg, dataDir)
	s.api.(*client).backoff = time.Millisecond
	return s
}

// strict are settings with which the KMS is asked for every call, as the
// tests of what the KMS answers need it.
func strict(env map[string]string) map[string]string { return with(env, envCacheTTL, "0") }

// wrappedOf is the wrapped intermediate key in a sealed key.
func wrappedOf(t testing.TB, sealed []byte) string {
	t.Helper()
	_, _, wrapped, err := parseSealed(sealed)
	if err != nil {
		t.Fatalf("parseSealed(%q): %v", sealed, err)
	}
	return wrapped
}

// eventually waits for something a background call brings about.
func eventually(t testing.TB, what string, ok func() bool) {
	t.Helper()
	for deadline := time.Now().Add(5 * time.Second); !ok(); time.Sleep(5 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting: %s", what)
		}
	}
}

func seal(t testing.TB, s *service, keyID, context string) (kek, sealed []byte) {
	t.Helper()
	out, err := s.generate(&plugin.GenerateKeyRequest{KeyID: keyID, Context: []byte(context)})
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}
	if len(out.Plaintext) != 32 {
		t.Fatalf("the key has %d bytes, want 32", len(out.Plaintext))
	}
	return out.Plaintext, out.Ciphertext
}

func open(s *service, keyID string, sealed []byte, context string) ([]byte, error) {
	out, err := s.decrypt(&plugin.DecryptRequest{KeyID: keyID, Ciphertext: sealed, Context: []byte(context)})
	if err != nil {
		return nil, err
	}
	return out.Plaintext, nil
}

func mustOpen(t testing.TB, s *service, keyID string, sealed []byte, context string) []byte {
	t.Helper()
	kek, err := open(s, keyID, sealed, context)
	if err != nil {
		t.Fatalf("Decrypt: %v", err)
	}
	return kek
}

func wantErr(t testing.TB, err error, parts ...string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want one with %q", parts)
	}
	for _, p := range parts {
		if !strings.Contains(err.Error(), p) {
			t.Fatalf("error %q lacks %q", err, p)
		}
	}
}

func TestRoundTripServicePrincipal(t *testing.T) {
	m := newMock(t)
	s := start(t, principalEnv(t, m))
	kek, sealed := seal(t, s, "", "bucket/key")
	if !bytes.HasPrefix(sealed, []byte("sakura-kms:v2:"+keyA+":")) {
		t.Fatalf("sealed form %q", sealed)
	}
	if bytes.Contains(sealed, kek) {
		t.Fatal("the sealed form holds the key")
	}
	for range 3 {
		if got := mustOpen(t, s, "", sealed, "bucket/key"); !bytes.Equal(got, kek) {
			t.Fatal("Decrypt returned another key")
		}
	}
	kek2, sealed2 := seal(t, s, "", "bucket/key")
	if bytes.Equal(kek, kek2) || bytes.Equal(sealed, sealed2) {
		t.Fatal("two calls gave the same key")
	}
	// The KMS wrapped one intermediate key; the rest happened on this machine.
	if m.Count("token") != 1 || m.Count("encrypt") != 1 || m.Count("decrypt") != 0 {
		t.Fatalf("calls for 2 writes and 3 reads: token %d, encrypt %d, decrypt %d; want 1, 1, 0", m.Count("token"), m.Count("encrypt"), m.Count("decrypt"))
	}
	// Another server opens it with nothing but the sealed form and the KMS.
	if got := mustOpen(t, start(t, principalEnv(t, m)), "", sealed, "bucket/key"); !bytes.Equal(got, kek) {
		t.Fatal("another server opened another key")
	}
	if m.Count("decrypt") != 1 {
		t.Fatalf("%d decrypt calls for the read on another server, want 1", m.Count("decrypt"))
	}
	for _, h := range m.SeenAuthorization() {
		if !strings.HasPrefix(h, "Bearer ") {
			t.Fatalf("Authorization %q", h)
		}
	}
}

func TestRoundTripAPIKey(t *testing.T) {
	m := newMock(t)
	s := start(t, apiKeyEnv(m))
	kek, sealed := seal(t, s, "", "bucket/key")
	if got := mustOpen(t, s, "", sealed, "bucket/key"); !bytes.Equal(got, kek) {
		t.Fatal("Decrypt returned another key")
	}
	if m.Count("token") != 0 {
		t.Fatal("an API key needs no access token")
	}
	for _, h := range m.SeenAuthorization() {
		if !strings.HasPrefix(h, "Basic ") {
			t.Fatalf("Authorization %q", h)
		}
	}
}

func TestSecretKeyFiles(t *testing.T) {
	m := newMock(t)
	dir := t.TempDir()
	pemFile, secretFile := filepath.Join(dir, "sp.pem"), filepath.Join(dir, "secret")
	// PKCS #1, as `openssl genrsa -traditional` writes it.
	pkcs1 := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(testRSA())})
	if err := os.WriteFile(pemFile, pkcs1, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(secretFile, []byte(apiSecret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	env := principalEnv(t, m)
	delete(env, envSPKey)
	env[envSPKeyFile] = pemFile
	s := start(t, env)
	_, sealed := seal(t, s, "", "b/k")
	mustOpen(t, s, "", sealed, "b/k")

	env = apiKeyEnv(m)
	delete(env, envSecret)
	env[envSecretFile] = secretFile
	mustOpen(t, start(t, env), "", sealed, "b/k")

	// A variable that cannot hold line breaks: \n written out.
	env = principalEnv(t, m)
	env[envSPKey] = strings.ReplaceAll(strings.TrimSpace(env[envSPKey]), "\n", `\n`)
	mustOpen(t, start(t, env), "", sealed, "b/k")
}

func TestKeyIsBoundToItsObject(t *testing.T) {
	m := newMock(t)
	s := start(t, with(apiKeyEnv(m), envKeys, "team-a="+keyB))
	_, sealed := seal(t, s, "team-a", "bucket/key")
	mustOpen(t, s, "team-a", sealed, "bucket/key")
	_, err := open(s, "team-a", sealed, "bucket/other")
	wantErr(t, err, "belongs to another object")
	_, err = open(s, "", sealed, "bucket/key")
	wantErr(t, err, "belongs to another object")
}

func TestNamedKeys(t *testing.T) {
	m := newMock(t)
	s := start(t, with(apiKeyEnv(m), envKeys, "team-a="+keyB+", team-c = 110000000003"))
	for keyID, resource := range map[string]string{"": keyA, "team-a": keyB, "arn:aws:kms:team-a": keyB, keyA: keyA, keyB: keyB} {
		kek, sealed := seal(t, s, keyID, "b/k")
		if !bytes.HasPrefix(sealed, []byte(sealPrefix+resource+":")) {
			t.Fatalf("key ID %q sealed as %q, want KMS key %s", keyID, sealed, resource)
		}
		if got := mustOpen(t, s, keyID, sealed, "b/k"); !bytes.Equal(got, kek) {
			t.Fatal("Decrypt returned another key")
		}
	}
	// Each KMS key wraps an intermediate key of its own, and only one.
	_, sealedA := seal(t, s, "", "b/k")
	_, sealedB := seal(t, s, "team-a", "b/k")
	if wrappedOf(t, sealedA) == wrappedOf(t, sealedB) {
		t.Fatal("two KMS keys share an intermediate key")
	}
	if n := m.Count("encrypt"); n != 2 {
		t.Fatalf("%d intermediate keys were wrapped for 2 KMS keys", n)
	}
	_, err := s.generate(&plugin.GenerateKeyRequest{KeyID: "team-b", Context: []byte("b/k")})
	wantErr(t, err, `unknown KMS key "team-b"`, envKeys)
	// A key the settings name but the service does not have.
	_, err = s.generate(&plugin.GenerateKeyRequest{KeyID: "team-c", Context: []byte("b/k")})
	wantErr(t, err, "HTTP 404", "110000000003")
	// A resource ID the settings do not name is not passed on.
	before := m.Count("encrypt")
	_, err = s.generate(&plugin.GenerateKeyRequest{KeyID: "110000000099", Context: []byte("b/k")})
	wantErr(t, err, "unknown KMS key")
	if m.Count("encrypt") != before {
		t.Fatal("an unknown key ID reached the API")
	}
}

// Objects keep the resource ID of their KMS key, so they stay readable
// after the default key changes.
func TestObjectsSurviveAChangeOfTheDefaultKey(t *testing.T) {
	m := newMock(t)
	kek, sealed := seal(t, start(t, apiKeyEnv(m)), "", "b/k")
	s2 := start(t, with(apiKeyEnv(m), envKeyID, keyB))
	if got := mustOpen(t, s2, "", sealed, "b/k"); !bytes.Equal(got, kek) {
		t.Fatal("Decrypt returned another key")
	}
	_, sealed2 := seal(t, s2, "", "b/k")
	if !bytes.HasPrefix(sealed2, []byte(sealPrefix+keyB+":")) {
		t.Fatalf("new objects are sealed as %q, want KMS key %s", sealed2, keyB)
	}
}

func TestRotation(t *testing.T) {
	m := newMock(t)
	s := start(t, apiKeyEnv(m))
	kek, sealed := seal(t, s, "", "b/k")
	m.Rotate(keyA)
	s.forget()
	if got := mustOpen(t, s, "", sealed, "b/k"); !bytes.Equal(got, kek) {
		t.Fatal("a key sealed before the rotation opened to another key")
	}
	kek2, sealed2 := seal(t, s, "", "b/k")
	fresh := start(t, apiKeyEnv(m))
	if got := mustOpen(t, fresh, "", sealed2, "b/k"); !bytes.Equal(got, kek2) {
		t.Fatal("a key sealed after the rotation opened to another key")
	}
	kek3, sealed3 := seal(t, fresh, "", "b/k")
	if got := mustOpen(t, start(t, apiKeyEnv(m)), "", sealed3, "b/k"); !bytes.Equal(got, kek3) {
		t.Fatal("an intermediate key wrapped after the rotation opened to another key")
	}
}

// With SAKURA_KMS_CACHE_TTL=0 the KMS is asked for every call, so what it
// refuses shows at once.
func TestSuspendedAndRestrictedKey(t *testing.T) {
	for _, env := range []func(testing.TB, *sakuramock.Server) map[string]string{principalEnv, func(_ testing.TB, m *sakuramock.Server) map[string]string { return apiKeyEnv(m) }} {
		m := newMock(t)
		s := start(t, strict(env(t, m)))
		kek, sealed := seal(t, s, "", "b/k")

		m.SetState(keyA, sakuramock.Suspended)
		before := m.Count("decrypt")
		_, err := open(s, "", sealed, "b/k")
		wantErr(t, err, "decrypt with key "+keyA, "HTTP 403", "suspended")
		if n := m.Count("decrypt") - before; n != 1 {
			t.Fatalf("a refused decrypt was sent %d times, want 1", n)
		}
		_, err = s.generate(&plugin.GenerateKeyRequest{Context: []byte("b/k")})
		wantErr(t, err, "key "+keyA, "HTTP 403")
		// A server that starts while the key is suspended writes nothing.
		_, err = start(t, env(t, m)).generate(&plugin.GenerateKeyRequest{Context: []byte("b/k")})
		wantErr(t, err, "encrypt with key "+keyA, "HTTP 403")

		// Restricted: the KMS still decrypts. The intermediate key the
		// server has stays in use; a new one cannot be made.
		m.SetState(keyA, sakuramock.Restricted)
		if got := mustOpen(t, s, "", sealed, "b/k"); !bytes.Equal(got, kek) {
			t.Fatal("Decrypt returned another key")
		}
		seal(t, s, "", "b/k")
		_, err = start(t, env(t, m)).generate(&plugin.GenerateKeyRequest{Context: []byte("b/k")})
		wantErr(t, err, "HTTP 403", "restricted")

		m.SetState(keyA, sakuramock.Active)
		mustOpen(t, s, "", sealed, "b/k")
		seal(t, s, "", "b/k")
	}
}

func TestStrictSettingAsksForEveryCall(t *testing.T) {
	m := newMock(t)
	s := start(t, strict(apiKeyEnv(m)))
	_, sealed := seal(t, s, "", "b/k")
	before := m.Count("decrypt")
	mustOpen(t, s, "", sealed, "b/k")
	mustOpen(t, s, "", sealed, "b/k")
	seal(t, s, "", "b/2")
	if n := m.Count("decrypt") - before; n != 3 {
		t.Fatalf("%d decrypt calls for 2 reads and a write, want 3", n)
	}
	if n := m.Count("encrypt"); n != 1 {
		t.Fatalf("%d intermediate keys were wrapped, want 1", n)
	}
}

// An opened intermediate key is used for SAKURA_KMS_CACHE_TTL after the
// KMS last opened it, and not a moment longer.
func TestIntermediateKeyRunsOut(t *testing.T) {
	m := newMock(t)
	s := start(t, apiKeyEnv(m))
	if s.cfg.cacheTTL != 5*time.Minute {
		t.Fatalf("the default is %s", s.cfg.cacheTTL)
	}
	var mu sync.Mutex
	now := time.Unix(1_800_000_000, 0)
	s.now = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	advance := func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }

	kek, sealed := seal(t, s, "", "b/k")
	for i := range 50 {
		k, sl := seal(t, s, "", "b/"+string(rune('a'+i%26)))
		mustOpen(t, s, "", sl, "b/"+string(rune('a'+i%26)))
		if bytes.Equal(k, kek) {
			t.Fatal("two objects got the same key")
		}
	}
	if m.Count("encrypt") != 1 || m.Count("decrypt") != 0 {
		t.Fatalf("calls for 51 writes and 50 reads: encrypt %d, decrypt %d; want 1 and 0", m.Count("encrypt"), m.Count("decrypt"))
	}

	// In the first half of the time nothing is asked.
	advance(2 * time.Minute)
	mustOpen(t, s, "", sealed, "b/k")
	if n := m.Count("decrypt"); n != 0 {
		t.Fatalf("%d decrypt calls in the first half, want 0", n)
	}
	// In the second half a call has the KMS open the key again, without
	// waiting for it: the time starts anew.
	advance(time.Minute)
	mustOpen(t, s, "", sealed, "b/k")
	eventually(t, "the key is opened again in the background", func() bool {
		im := s.entry(keyA, wrappedOf(t, sealed))
		im.mu.Lock()
		defer im.mu.Unlock()
		return m.Count("decrypt") == 1 && !im.refreshing
	})
	advance(4 * time.Minute) // 7 minutes after it was made, 4 after it was opened again
	mustOpen(t, s, "", sealed, "b/k")
	eventually(t, "the second background call", func() bool {
		im := s.entry(keyA, wrappedOf(t, sealed))
		im.mu.Lock()
		defer im.mu.Unlock()
		return m.Count("decrypt") == 2 && !im.refreshing
	})

	// The KMS key is suspended: the key in memory serves until its time ...
	m.SetState(keyA, sakuramock.Suspended)
	advance(4 * time.Minute)
	if got := mustOpen(t, s, "", sealed, "b/k"); !bytes.Equal(got, kek) {
		t.Fatal("Decrypt returned another key")
	}
	seal(t, s, "", "b/k")
	eventually(t, "a refused background call", func() bool {
		im := s.entry(keyA, wrappedOf(t, sealed))
		im.mu.Lock()
		defer im.mu.Unlock()
		return m.Count("decrypt") >= 3 && !im.refreshing
	})
	advance(59 * time.Second)
	mustOpen(t, s, "", sealed, "b/k")
	// ... and no longer, for reads and for writes.
	advance(2 * time.Second)
	_, err := open(s, "", sealed, "b/k")
	wantErr(t, err, "decrypt with key "+keyA, "HTTP 403")
	_, err = s.generate(&plugin.GenerateKeyRequest{Context: []byte("b/2")})
	wantErr(t, err, "HTTP 403")
	im := s.entry(keyA, wrappedOf(t, sealed))
	im.mu.Lock()
	held := im.key != nil
	im.mu.Unlock()
	if held {
		t.Fatal("the intermediate key is still in memory after it ran out")
	}
	// Every call asks while the KMS refuses, and none makes a new key.
	before := m.Count("decrypt")
	_, _ = open(s, "", sealed, "b/k")
	_, _ = open(s, "", sealed, "b/k")
	if n := m.Count("decrypt") - before; n != 2 {
		t.Fatalf("%d decrypt calls for 2 reads while the key is suspended, want 2", n)
	}
	if n := m.Count("encrypt"); n != 1 {
		t.Fatalf("%d intermediate keys were wrapped, want 1", n)
	}
	// Enabled again: one call to the KMS, then none.
	m.SetState(keyA, sakuramock.Active)
	before = m.Count("decrypt")
	for range 3 {
		if got := mustOpen(t, s, "", sealed, "b/k"); !bytes.Equal(got, kek) {
			t.Fatal("Decrypt returned another key")
		}
	}
	if n := m.Count("decrypt") - before; n != 1 {
		t.Fatalf("%d decrypt calls for 3 reads after the key was enabled, want 1", n)
	}
}

// A server keeps its wrapped intermediate key in the data directory Pinion
// gives the plugin, so it does not make one at every start.
func TestIntermediateKeyAcrossRestarts(t *testing.T) {
	m := newMock(t)
	dir := filepath.Join(t.TempDir(), "plugin-data")
	s1 := startIn(t, apiKeyEnv(m), dir)
	kek, sealed := seal(t, s1, "", "b/k")
	file := filepath.Join(dir, "intermediate-"+keyA+".wrapped")
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	if string(raw) != filePrefix+keyA+":"+wrappedOf(t, sealed)+"\n" {
		t.Fatalf("the file holds %q", raw)
	}
	s1.mu.Lock()
	inMemory := bytes.Clone(s1.current[keyA].key)
	s1.mu.Unlock()
	if len(inMemory) != keySize || bytes.Contains(raw, inMemory) || bytes.Contains(raw, []byte(base64.StdEncoding.EncodeToString(inMemory))) {
		t.Fatal("the file holds the intermediate key itself")
	}

	// The next run: the KMS opens the kept key, no new one is made.
	s2 := startIn(t, apiKeyEnv(m), dir)
	_, sealed2 := seal(t, s2, "", "b/2")
	if wrappedOf(t, sealed2) != wrappedOf(t, sealed) {
		t.Fatal("the next run made another intermediate key")
	}
	if got := mustOpen(t, s2, "", sealed, "b/k"); !bytes.Equal(got, kek) {
		t.Fatal("Decrypt returned another key")
	}
	if m.Count("encrypt") != 1 || m.Count("decrypt") != 1 {
		t.Fatalf("calls over two runs: encrypt %d, decrypt %d; want 1 and 1", m.Count("encrypt"), m.Count("decrypt"))
	}

	// While the KMS key is suspended, a run does not make a new key either.
	m.SetState(keyA, sakuramock.Suspended)
	s3 := startIn(t, apiKeyEnv(m), dir)
	_, err = s3.generate(&plugin.GenerateKeyRequest{Context: []byte("b/3")})
	wantErr(t, err, "decrypt with key "+keyA, "HTTP 403")
	if n := m.Count("encrypt"); n != 1 {
		t.Fatalf("a run with a suspended key called encrypt (%d calls)", n)
	}
	m.SetState(keyA, sakuramock.Active)
	seal(t, s3, "", "b/3")

	// Without the file a run makes a new key, and still reads the old objects.
	s4 := start(t, apiKeyEnv(m))
	_, sealed4 := seal(t, s4, "", "b/4")
	if wrappedOf(t, sealed4) == wrappedOf(t, sealed) {
		t.Fatal("a run without the file has the same intermediate key")
	}
	if got := mustOpen(t, s4, "", sealed, "b/k"); !bytes.Equal(got, kek) {
		t.Fatal("Decrypt returned another key")
	}

	// A file that is not one of the plugin's stops writes and is left alone.
	if err := os.WriteFile(file, []byte("something else\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	before := m.Count("encrypt")
	s5 := startIn(t, apiKeyEnv(m), dir)
	_, err = s5.generate(&plugin.GenerateKeyRequest{Context: []byte("b/5")})
	wantErr(t, err, "is not a wrapped intermediate key", "move it away")
	if got := mustOpen(t, s5, "", sealed, "b/k"); !bytes.Equal(got, kek) {
		t.Fatal("reads need the file")
	}
	if b, _ := os.ReadFile(file); string(b) != "something else\n" || m.Count("encrypt") != before {
		t.Fatal("the file was replaced")
	}

	// A data directory that cannot be written: the key is made all the same.
	blocked := filepath.Join(t.TempDir(), "a-file")
	if err := os.WriteFile(blocked, nil, 0o600); err != nil {
		t.Fatal(err)
	}
	s6 := startIn(t, apiKeyEnv(m), filepath.Join(blocked, "sub"))
	k6, sealed6 := seal(t, s6, "", "b/6")
	if got := mustOpen(t, start(t, apiKeyEnv(m)), "", sealed6, "b/6"); !bytes.Equal(got, k6) {
		t.Fatal("Decrypt returned another key")
	}
}

// Many calls at once: one intermediate key is made, and one call opens it.
func TestConcurrentCalls(t *testing.T) {
	m := newMock(t)
	s := start(t, principalEnv(t, m))
	m.SetDelay(50 * time.Millisecond)
	all := func(f func(i int)) {
		var wg sync.WaitGroup
		for i := range 32 {
			wg.Add(1)
			go func() { defer wg.Done(); f(i) }()
		}
		wg.Wait()
	}
	sealed, keks := make([][]byte, 32), make([][]byte, 32)
	all(func(i int) {
		out, err := s.generate(&plugin.GenerateKeyRequest{Context: []byte{byte(i)}})
		if err != nil {
			t.Error(err)
			return
		}
		keks[i], sealed[i] = out.Plaintext, out.Ciphertext
	})
	if t.Failed() {
		t.FailNow()
	}
	if m.Count("encrypt") != 1 || m.Count("decrypt") != 0 || m.Count("token") != 1 {
		t.Fatalf("32 writes at once: encrypt %d, decrypt %d, token %d; want 1, 0, 1", m.Count("encrypt"), m.Count("decrypt"), m.Count("token"))
	}
	s.forget()
	all(func(i int) {
		got, err := open(s, "", sealed[i], string([]byte{byte(i)}))
		if err != nil || !bytes.Equal(got, keks[i]) {
			t.Errorf("read %d: %v", i, err)
		}
	})
	if n := m.Count("decrypt"); n != 1 {
		t.Fatalf("32 reads at once: %d decrypt calls, want 1", n)
	}
}

// The intermediate keys of other servers are opened as their objects are
// read; the plugin remembers a bounded number of them.
func TestManyIntermediateKeys(t *testing.T) {
	m := newMock(t)
	s := start(t, apiKeyEnv(m))
	kek, sealed := seal(t, s, "", "b/k")
	for range maxEntries + 10 {
		k, sl := seal(t, start(t, apiKeyEnv(m)), "", "b/other")
		if got := mustOpen(t, s, "", sl, "b/other"); !bytes.Equal(got, k) {
			t.Fatal("Decrypt returned another key")
		}
	}
	s.mu.Lock()
	n := len(s.opened)
	s.mu.Unlock()
	if n > maxEntries {
		t.Fatalf("%d intermediate keys are remembered, want at most %d", n, maxEntries)
	}
	before := m.Count("decrypt")
	_, sealed2 := seal(t, s, "", "b/2")
	if got := mustOpen(t, s, "", sealed, "b/k"); !bytes.Equal(got, kek) || wrappedOf(t, sealed2) != wrappedOf(t, sealed) {
		t.Fatal("the server's own intermediate key was forgotten")
	}
	if m.Count("decrypt") != before {
		t.Fatal("the server's own intermediate key was opened again")
	}
}

func TestRefusedCredentials(t *testing.T) {
	m := newMock(t)
	good := start(t, strict(apiKeyEnv(m)))
	_, sealed := seal(t, good, "", "b/k")

	t.Run("wrong API secret", func(t *testing.T) {
		before := m.Count("decrypt")
		s := start(t, with(apiKeyEnv(m), envSecret, "WRONGMARKERwrongmarker"))
		_, err := open(s, "", sealed, "b/k")
		wantErr(t, err, "HTTP 401", "refused the credentials")
		if n := m.Count("decrypt") - before; n != 1 {
			t.Fatalf("refused credentials were sent %d times, want 1", n)
		}
		if strings.Contains(err.Error(), "WRONGMARKER") || strings.Contains(err.Error(), apiToken) {
			t.Fatalf("the error holds credentials: %v", err)
		}
	})
	t.Run("no role", func(t *testing.T) {
		m.SetRole(false)
		defer m.SetRole(true)
		_, err := open(good, "", sealed, "b/k")
		wantErr(t, err, "HTTP 403", "may encrypt and decrypt")
	})
	t.Run("service principal key removed", func(t *testing.T) {
		s := start(t, principalEnv(t, m))
		m.RemoveServicePrincipalKey(principalID, kid)
		defer m.AddServicePrincipalKey(principalID, kid, &testRSA().PublicKey)
		tokens, calls := m.Count("token"), m.Count("decrypt")
		_, err := open(s, "", sealed, "b/k")
		wantErr(t, err, "sign in failed", "HTTP 401", envSPKeyID)
		if n := m.Count("token") - tokens; n != 1 {
			t.Fatalf("a refused sign-in was sent %d times, want 1", n)
		}
		if m.Count("decrypt") != calls {
			t.Fatal("the KMS was called without an access token")
		}
		// A refused sign-in is not repeated for a while, then tried again.
		_, err = open(s, "", sealed, "b/k")
		wantErr(t, err, "sign in failed", "HTTP 401")
		if n := m.Count("token") - tokens; n != 1 {
			t.Fatalf("%d sign-ins for two calls right after a refusal, want 1", n)
		}
		m.AddServicePrincipalKey(principalID, kid, &testRSA().PublicKey)
		auth := s.api.(*client).auth.(*bearerAuth)
		auth.now = func() time.Time { return time.Now().Add(signInPause + time.Second) }
		_, err = open(s, "", sealed, "b/k")
		// The clock of this test runs ahead now, so the service refuses the
		// assertion as one from the future: what counts is that it was asked.
		if n := m.Count("token") - tokens; n != 2 {
			t.Fatalf("%d sign-ins after the pause, want 2 (%v)", n, err)
		}
	})
	t.Run("another private key", func(t *testing.T) {
		other, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		s := start(t, with(principalEnv(t, m), envSPKey, pkcs8PEM(t, other)))
		_, err = open(s, "", sealed, "b/k")
		wantErr(t, err, "sign in failed", "HTTP 401")
	})
	t.Run("unknown key", func(t *testing.T) {
		s := start(t, with(apiKeyEnv(m), envKeyID, "110000000404"))
		_, err := s.generate(&plugin.GenerateKeyRequest{Context: []byte("b/k")})
		wantErr(t, err, "HTTP 404", envKeyID)
	})
}

func TestAccessTokenIsRenewed(t *testing.T) {
	m := newMock(t)
	// A token that lives a second longer than the margin the plugin keeps.
	m.SetTokenLifetime(tokenRenewBefore + time.Second)
	s := start(t, strict(principalEnv(t, m)))
	_, sealed := seal(t, s, "", "b/k")
	mustOpen(t, s, "", sealed, "b/k")
	if n := m.Count("token"); n != 1 {
		t.Fatalf("%d tokens, want 1", n)
	}
	// Shortly before it expires, the plugin asks for a new one.
	m.SetTokenLifetime(time.Hour)
	time.Sleep(1100 * time.Millisecond)
	mustOpen(t, s, "", sealed, "b/k")
	if n := m.Count("token"); n != 2 {
		t.Fatalf("%d tokens after the first neared its end, want 2", n)
	}

	// A token the service withdrew early: one new sign-in, the call succeeds.
	m.RevokeTokens()
	mustOpen(t, s, "", sealed, "b/k")
	if n := m.Count("token"); n != 3 {
		t.Fatalf("%d tokens after a revocation, want 3", n)
	}
	// Credentials that stay refused do not loop.
	m.RevokeTokens()
	m.FailNext(5, "decrypt", http.StatusUnauthorized, nil)
	before := m.Count("decrypt")
	_, err := open(s, "", sealed, "b/k")
	wantErr(t, err, "HTTP 401")
	if n := m.Count("decrypt") - before; n != 2 {
		t.Fatalf("%d tries with refused tokens, want 2", n)
	}
}

func TestRetries(t *testing.T) {
	m := newMock(t)
	s := start(t, strict(apiKeyEnv(m)))
	_, sealed := seal(t, s, "", "b/k")

	for _, status := range []int{http.StatusServiceUnavailable, http.StatusInternalServerError, http.StatusBadGateway, http.StatusTooManyRequests} {
		before := m.Count("decrypt")
		m.FailNext(2, "decrypt", status, nil)
		mustOpen(t, s, "", sealed, "b/k")
		if n := m.Count("decrypt") - before; n != 3 {
			t.Fatalf("HTTP %d twice: %d tries, want 3", status, n)
		}
	}
	before := m.Count("decrypt")
	m.FailNext(3, "decrypt", http.StatusServiceUnavailable, nil)
	_, err := open(s, "", sealed, "b/k")
	wantErr(t, err, "HTTP 503")
	if n := m.Count("decrypt") - before; n != 3 {
		t.Fatalf("a failing service was tried %d times, want 3", n)
	}
	// What will not pass is not tried again.
	before = m.Count("decrypt")
	m.FailNext(1, "decrypt", http.StatusBadRequest, nil)
	_, err = open(s, "", sealed, "b/k")
	wantErr(t, err, "HTTP 400")
	if n := m.Count("decrypt") - before; n != 1 {
		t.Fatalf("HTTP 400 was tried %d times, want 1", n)
	}
	// A failing token endpoint is tried again too.
	sp := start(t, principalEnv(t, m))
	m.FailNext(2, "token", http.StatusServiceUnavailable, nil)
	mustOpen(t, sp, "", sealed, "b/k")
	if n := m.Count("token"); n != 3 {
		t.Fatalf("token endpoint tried %d times, want 3", n)
	}
	// Retry-After is honoured, up to 2 seconds.
	m.FailNext(1, "decrypt", http.StatusTooManyRequests, http.Header{"Retry-After": {"1"}})
	began := time.Now()
	mustOpen(t, s, "", sealed, "b/k")
	if d := time.Since(began); d < 900*time.Millisecond || d > 3*time.Second {
		t.Fatalf("waited %s after Retry-After: 1", d)
	}
}

func TestTimeout(t *testing.T) {
	m := newMock(t)
	s := start(t, strict(apiKeyEnv(m)))
	_, sealed := seal(t, s, "", "b/k")
	s.cfg.callTimeout = 400 * time.Millisecond
	s.api.(*client).attemptTimeout = 150 * time.Millisecond
	m.SetDelay(2 * time.Second)
	began := time.Now()
	_, err := open(s, "", sealed, "b/k")
	wantErr(t, err, "decrypt with key "+keyA, "no answer in time")
	if d := time.Since(began); d > time.Second {
		t.Fatalf("gave up after %s, want within the call timeout", d)
	}
	_, err = s.generate(&plugin.GenerateKeyRequest{Context: []byte("b/k")})
	wantErr(t, err, "key "+keyA, "no answer in time")
	_, err = start(t, with(apiKeyEnv(m), envCallTimeout, "1s")).generate(&plugin.GenerateKeyRequest{Context: []byte("b/k")})
	wantErr(t, err, "encrypt with key "+keyA, "no answer in time")
	m.SetDelay(0)
	mustOpen(t, s, "", sealed, "b/k")
}

func TestUnreachableAPI(t *testing.T) {
	m := newMock(t)
	s := start(t, strict(apiKeyEnv(m)))
	_, sealed := seal(t, s, "", "b/k")
	m.Close()
	_, err := open(s, "", sealed, "b/k")
	wantErr(t, err, "decrypt with key "+keyA, "cannot reach the API")
	if strings.Contains(err.Error(), "127.0.0.1") {
		t.Fatalf("the error quotes the URL: %v", err)
	}
}

// answering starts an API that answers every call the same way.
func answering(t *testing.T, status int, body string, header http.Header) (env map[string]string, calls *int) {
	t.Helper()
	calls = new(int)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		*calls++
		for k, v := range header {
			w.Header()[k] = v
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	return map[string]string{envKeyID: keyA, envEndpoint: srv.URL, envToken: apiToken, envSecret: apiSecret}, calls
}

func TestUnexpectedAnswers(t *testing.T) {
	sealed := formatSealed(keyA, make([]byte, saltSize+keySize+16), "QUJD")
	b64 := base64.StdEncoding.EncodeToString
	for name, c := range map[string]struct{ body, want string }{
		"not JSON":          {"<html>busy</html>", "not JSON"},
		"no plaintext":      {`{"Key":{}}`, "without a plaintext"},
		"not base64":        {`{"Key":{"Plain":"***"}}`, "without a plaintext"},
		"wrong length":      {`{"Key":{"Plain":"QUJD"}}`, "not an intermediate key of this plugin"},
		"something else":    {`{"Key":{"Plain":"` + b64(make([]byte, keySize+len(wrapMark))) + `"}}`, "not an intermediate key of this plugin"},
		"another object":    {`{"Key":{"Plain":"` + b64(append(make([]byte, keySize), wrapMark[:]...)) + `"}}`, "belongs to another object"},
		"plaintext too big": {`{"Key":{"Plain":"` + b64(append(make([]byte, keySize+1), wrapMark[:]...)) + `"}}`, "not an intermediate key of this plugin"},
	} {
		env, _ := answering(t, http.StatusOK, c.body, nil)
		_, err := open(start(t, env), "", sealed, "b/k")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", name, err, c.want)
		}
	}
	env, _ := answering(t, http.StatusOK, `{"Key":{}}`, nil)
	_, err := start(t, env).generate(&plugin.GenerateKeyRequest{})
	wantErr(t, err, "without a ciphertext")
	env, _ = answering(t, http.StatusOK, `{"Key":{"Cipher":"`+strings.Repeat("A", maxCipher+1)+`"}}`, nil)
	_, err = start(t, env).generate(&plugin.GenerateKeyRequest{})
	wantErr(t, err, "longer than its decrypt operation accepts")

	// Whatever an error body says, it is cut down and cleaned for the log.
	env, _ = answering(t, http.StatusForbidden, `{"error_code":"forbidden","error_msg":"line1\nline2 `+strings.Repeat("x", 500)+`"}`, nil)
	_, err = open(start(t, env), "", sealed, "b/k")
	wantErr(t, err, "HTTP 403", "forbidden: line1 line2")
	if strings.ContainsAny(err.Error(), "\r\n") || len(err.Error()) > 700 {
		t.Fatalf("error not cleaned: %q", err)
	}
}

// A redirect is not followed: it would hand the credentials to another host.
func TestRedirectsAreNotFollowed(t *testing.T) {
	elsewhere := 0
	other := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { elsewhere++ }))
	defer other.Close()
	env, _ := answering(t, http.StatusTemporaryRedirect, "", http.Header{"Location": {other.URL}})
	_, err := open(start(t, env), "", formatSealed(keyA, make([]byte, saltSize+keySize+16), "QUJD"), "b/k")
	wantErr(t, err, "HTTP 307")
	if elsewhere != 0 {
		t.Fatal("the redirect was followed")
	}
}

func TestSealedForm(t *testing.T) {
	local := bytes.Repeat([]byte{7}, saltSize+keySize+16)
	// The wrapped key is the service's text: whatever it holds is kept.
	id, l, w, err := parseSealed(formatSealed(keyA, local, "v9:abc+/==:x"))
	if err != nil || id != keyA || !bytes.Equal(l, local) || w != "v9:abc+/==:x" {
		t.Fatalf("parseSealed: %q %x %q %v", id, l, w, err)
	}
	m := newMock(t)
	s := start(t, apiKeyEnv(m))
	ok := base64.RawURLEncoding.EncodeToString(local)
	for _, bad := range []string{"", "x", "sakura-kms:v1:" + keyA + ":abc", "sakura-kms:v3:" + keyA + ":" + ok + ":abc",
		sealPrefix + keyA, sealPrefix + keyA + ":" + ok, sealPrefix + ":" + ok + ":abc", sealPrefix + "../../x:" + ok + ":abc",
		sealPrefix + keyA + ":" + ok + ":", sealPrefix + keyA + "::abc", sealPrefix + keyA + ":***:abc",
		sealPrefix + keyA + ":" + base64.RawURLEncoding.EncodeToString(local[:saltSize]) + ":abc",
		sealPrefix + keyA + ":" + ok + ":" + strings.Repeat("A", maxCipher+1)} {
		if _, err := open(s, "", []byte(bad), "b/k"); err == nil {
			t.Errorf("sealed form %q was accepted", clip(bad, 60))
		}
	}
	if m.Count("decrypt") != 0 {
		t.Fatal("a malformed sealed key reached the API")
	}
	// A sealed key that was tampered with does not open, wherever.
	kek, sealed := seal(t, s, "", "b/k")
	_, sealedLocal, wrapped, _ := parseSealed(sealed)
	for i := range sealedLocal {
		changed := bytes.Clone(sealedLocal)
		changed[i] ^= 1
		if _, err := open(s, "", formatSealed(keyA, changed, wrapped), "b/k"); err == nil {
			t.Fatalf("a sealed key with byte %d changed opened", i)
		}
	}
	// The sealed key of one intermediate key under the wrapped form of another.
	_, sealedOther := seal(t, start(t, apiKeyEnv(m)), "", "b/k")
	_, err = open(s, "", formatSealed(keyA, sealedLocal, wrappedOf(t, sealedOther)), "b/k")
	wantErr(t, err, "belongs to another object")
	// Under the resource ID of another KMS key the KMS does not open it.
	if _, err := open(start(t, apiKeyEnv(m)), "", formatSealed(keyB, sealedLocal, wrapped), "b/k"); err == nil {
		t.Fatal("a sealed key opened under another KMS key")
	}
	if got := mustOpen(t, s, "", sealed, "b/k"); !bytes.Equal(got, kek) {
		t.Fatal("Decrypt returned another key")
	}
	// Two sealed keys of one object share nothing but the wrapped key.
	_, again := seal(t, s, "", "b/k")
	_, againLocal, _, _ := parseSealed(again)
	if bytes.Equal(againLocal[:saltSize], sealedLocal[:saltSize]) || bytes.Equal(againLocal[saltSize:], sealedLocal[saltSize:]) {
		t.Fatal("two sealed keys repeat a salt or a ciphertext")
	}
}

func TestConfigErrors(t *testing.T) {
	m := newMock(t)
	ec, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	short, _ := rsa.GenerateKey(rand.Reader, 1024)
	sp, ak := principalEnv(t, m), apiKeyEnv(m)
	for name, c := range map[string]struct {
		env  map[string]string
		want string
	}{
		"nothing":               {map[string]string{}, envKeyID},
		"key name, not ID":      {with(ak, envKeyID, "my-key"), "digits only"},
		"no credentials":        {map[string]string{envKeyID: keyA}, "no credentials"},
		"both credentials":      {with(sp, envToken, apiToken, envSecret, apiSecret), "keep one"},
		"token without secret":  {with(ak, envSecret, ""), envSecret},
		"secret twice":          {with(ak, envSecretFile, "x"), "keep one"},
		"secret file missing":   {with(ak, envSecret, "", envSecretFile, filepath.Join(t.TempDir(), "none")), envSecretFile},
		"principal without key": {with(sp, envSPKey, ""), envSPKeyFile},
		"principal without kid": {with(sp, envSPKeyID, ""), envSPKeyID},
		"principal ID":          {with(sp, envSPID, "my-principal"), envSPID},
		"key file missing":      {with(sp, envSPKey, "", envSPKeyFile, filepath.Join(t.TempDir(), "none.pem")), envSPKeyFile},
		"key twice":             {with(sp, envSPKeyFile, "x.pem"), "keep one"},
		"not PEM":               {with(sp, envSPKey, "PEMMARKERnotpem"), "no PEM private key"},
		"EC key":                {with(sp, envSPKey, pkcs8PEM(t, ec)), "not an RSA key"},
		"short key":             {with(sp, envSPKey, pkcs8PEM(t, short)), "shorter than 2048"},
		"encrypted key":         {with(sp, envSPKey, "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n"), "passphrase"},
		"zone":                  {with(ak, envEndpoint, "", envZone, "../x"), envZone},
		"http endpoint":         {with(ak, envEndpoint, "http://kms.example.com/api"), "plain http"},
		"endpoint with secret":  {with(ak, envEndpoint, "https://user:pw@kms.example.com/api"), "must not hold credentials"},
		"token endpoint":        {with(sp, envTokenURL, "ftp://example.com"), envTokenURL},
		"keys":                  {with(ak, envKeys, "team-a"), "NAME=RESOURCE_ID"},
		"keys by name":          {with(ak, envKeys, "team-a=my-key"), "NAME=RESOURCE_ID"},
		"keys twice":            {with(ak, envKeys, "a="+keyA+",a="+keyB), "twice"},
		"cache":                 {with(ak, envCacheTTL, "2h"), envCacheTTL},
		"cache unit":            {with(ak, envCacheTTL, "60"), envCacheTTL},
		"timeout":               {with(ak, envCallTimeout, "10ms"), envCallTimeout},
	} {
		_, err := loadConfig(getter(c.env), os.ReadFile)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: error %v, want %q", name, err, c.want)
			continue
		}
		for _, secret := range []string{apiSecret, "PEMMARKER", "MII"} {
			if strings.Contains(err.Error(), secret) {
				t.Errorf("%s: the error holds a secret: %v", name, err)
			}
		}
	}
}

func TestConfigDefaults(t *testing.T) {
	c, err := loadConfig(getter(map[string]string{envKeyID: keyA, envToken: apiToken, envSecret: apiSecret}), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if c.endpoint != "https://secure.sakura.ad.jp/cloud/zone/is1a/api/cloud/1.1" || c.tokenURL != defaultTokenURL ||
		c.cacheTTL != 5*time.Minute || c.callTimeout != 10*time.Second {
		t.Fatalf("defaults: %+v", c)
	}
	c, err = loadConfig(getter(map[string]string{envKeyID: keyA, envToken: apiToken, envSecret: apiSecret, envZone: "tk1b",
		envCacheTTL: "90s", envCallTimeout: "4s"}), os.ReadFile)
	if err != nil {
		t.Fatal(err)
	}
	if c.endpoint != "https://secure.sakura.ad.jp/cloud/zone/tk1b/api/cloud/1.1" || c.cacheTTL != 90*time.Second || c.callTimeout != 4*time.Second {
		t.Fatalf("settings: %+v", c)
	}
	if strings.Contains(c.summary(), apiSecret) || strings.Contains(c.summary(), apiToken) {
		t.Fatalf("the summary holds credentials: %s", c.summary())
	}
}

// Pinion gives a plugin only the variables its manifest lists.
func TestManifestListsEveryVariable(t *testing.T) {
	raw, err := os.ReadFile("pinion-plugin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	man := strings.ReplaceAll(string(raw), "\r\n", "\n")
	for _, name := range envNames {
		if !strings.Contains(man, "    - "+name+"\n") {
			t.Errorf("pinion-plugin.yaml does not list %s under permissions.secrets", name)
		}
	}
	if n := strings.Count(man, "    - SAKURA_KMS_"); n != len(envNames) {
		t.Errorf("pinion-plugin.yaml lists %d variables, the plugin reads %d", n, len(envNames))
	}
	if !strings.Contains(man, "\nversion: "+version+"\n") {
		t.Errorf("pinion-plugin.yaml and main.go disagree on the version (%s)", version)
	}
}

func TestCheckCommand(t *testing.T) {
	m := newMock(t)
	run := func(env map[string]string, args ...string) (int, string) {
		var out, errOut bytes.Buffer
		code := command(args, getter(env), &out, &errOut)
		return code, out.String() + errOut.String()
	}
	for _, env := range []map[string]string{principalEnv(t, m), apiKeyEnv(m)} {
		m = newMock(t)
		env[envEndpoint], env[envTokenURL] = m.APIURL(), m.TokenURL()
		if env[envSPID] == "" {
			delete(env, envTokenURL)
		}
		code, out := run(env, "check")
		if code != 0 || !strings.Contains(out, "OK: sealed and opened a key with KMS key "+keyA) {
			t.Fatalf("check: exit %d\n%s", code, out)
		}
		if strings.Contains(out, apiSecret) || strings.Contains(out, "PRIVATE KEY") {
			t.Fatalf("check printed credentials:\n%s", out)
		}
		if !strings.Contains(out, "timings:") || strings.Count(out, "encrypt ") != 1 || strings.Count(out, "decrypt ") != 1 ||
			!strings.Contains(out, "then 1000 keys sealed and opened on this machine") {
			t.Fatalf("check did not time the calls:\n%s", out)
		}
		if m.Count("encrypt") != 1 || m.Count("decrypt") != 1 {
			t.Fatalf("check called encrypt %d and decrypt %d times, want 1 and 1", m.Count("encrypt"), m.Count("decrypt"))
		}
		if signsIn := env[envSPID] != ""; strings.Contains(out, "sign in ") != signsIn {
			t.Fatalf("sign-in timing with a service principal %v:\n%s", signsIn, out)
		}
	}
	m.SetState(keyA, sakuramock.Suspended)
	code, out := run(apiKeyEnv(m), "check")
	if code != 1 || !strings.Contains(out, "FAILED:") || !strings.Contains(out, "HTTP 403") {
		t.Fatalf("check with a suspended key: exit %d\n%s", code, out)
	}
	code, out = run(map[string]string{}, "check")
	if code != 1 || !strings.Contains(out, "not configured") {
		t.Fatalf("check without settings: exit %d\n%s", code, out)
	}
	if code, _ := run(nil, "frobnicate"); code != 2 {
		t.Fatalf("unknown command: exit %d", code)
	}
}

// The check fails when the KMS answers with something that is not the key
// it wrapped.
type lyingAPI struct {
	kmsAPI
	plain []byte
}

func (l lyingAPI) decrypt(context.Context, string, string) ([]byte, error) {
	return l.plain, nil
}

func TestCheckNoticesAWrongKey(t *testing.T) {
	m := newMock(t)
	for name, plain := range map[string][]byte{
		"zeros":                    make([]byte, 64),
		"another intermediate key": append(bytes.Repeat([]byte{9}, keySize), wrapMark[:]...),
	} {
		s := start(t, apiKeyEnv(m))
		if err := s.check(context.Background()); err != nil {
			t.Fatal(err)
		}
		s.api = lyingAPI{s.api, plain}
		if err := s.check(context.Background()); err == nil {
			t.Fatalf("check passed although decrypt returned %s", name)
		}
		if !bytes.Equal(plain[:keySize], bytes.Repeat(plain[:1], keySize)) {
			t.Fatal("the plugin wrote into what the API returned")
		}
	}
}

func TestErrorsAreCallErrors(t *testing.T) {
	m := newMock(t)
	s := start(t, apiKeyEnv(m))
	m.SetState(keyA, sakuramock.Suspended)
	_, err := s.generate(&plugin.GenerateKeyRequest{})
	var ce *callError
	if !errors.As(err, &ce) || ce.status != http.StatusForbidden || ce.keyID != keyA || ce.temporary {
		t.Fatalf("error %#v", err)
	}
}
