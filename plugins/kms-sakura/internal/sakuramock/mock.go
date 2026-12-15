// SPDX-License-Identifier: MIT OR Apache-2.0

// Package sakuramock is a stand-in for the parts of the SAKURA Cloud API
// the plugin calls, for tests: the encrypt and decrypt operations of KMS
// keys and the token endpoint of service principals.
//
// It follows the published manual and OpenAPI description for requests and
// responses. Those do not say how errors look, so the status codes and
// bodies of refusals here (403 for a suspended key, say) are assumptions;
// the plugin must not depend on more than "not 200".
package sakuramock

import (
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"time"
)

// Paths of the real API, below the server's URL.
const (
	APIPath   = "/cloud/zone/is1a/api/cloud/1.1"
	TokenPath = "/cloud/api/iam/1.0/service-principals/oauth2/token"
)

// Key states.
const (
	Active     = "active"
	Restricted = "restricted" // decrypts only
	Suspended  = "suspended"  // neither encrypts nor decrypts
)

// Server is a mock API.
type Server struct {
	*httptest.Server

	mu         sync.Mutex
	keys       map[string]*key
	basic      map[string]bool // "token:secret"
	principals map[string]*principal
	tokens     map[string]time.Time // access token -> expiry
	tokenLife  time.Duration
	mayUse     bool // the credentials hold a role that may encrypt and decrypt
	faults     []fault
	delay      time.Duration
	counts     map[string]int
	seenAuth   []string
}

type key struct {
	state     string
	materials [][]byte // one per rotation; the last encrypts
}

type principal struct {
	keys map[string]*rsa.PublicKey // by KID
}

type fault struct {
	op     string // "encrypt", "decrypt", "token" or "" for any
	status int
	header http.Header
}

// New starts a mock API.
func New() *Server {
	s := &Server{keys: map[string]*key{}, basic: map[string]bool{}, principals: map[string]*principal{},
		tokens: map[string]time.Time{}, tokenLife: time.Hour, mayUse: true, counts: map[string]int{}}
	s.Server = httptest.NewServer(http.HandlerFunc(s.serve))
	return s
}

// APIURL is the value of SAKURA_KMS_ENDPOINT for this server.
func (s *Server) APIURL() string { return s.URL + APIPath }

// TokenURL is the value of SAKURA_KMS_TOKEN_ENDPOINT for this server.
func (s *Server) TokenURL() string { return s.URL + TokenPath }

// AddKey creates an active KMS key.
func (s *Server) AddKey(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[id] = &key{state: Active, materials: [][]byte{random(32)}}
}

// SetState changes a key's state.
func (s *Server) SetState(id, state string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.keys[id].state = state
}

// Rotate gives a key new material; older ciphertexts still decrypt.
func (s *Server) Rotate(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	k := s.keys[id]
	k.materials = append(k.materials, random(32))
}

// AddAPIKey accepts an API key (Basic authentication).
func (s *Server) AddAPIKey(token, secret string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.basic[token+":"+secret] = true
}

// AddServicePrincipalKey registers the public key of a service principal key.
func (s *Server) AddServicePrincipalKey(principalID, kid string, pub *rsa.PublicKey) {
	s.mu.Lock()
	defer s.mu.Unlock()
	p := s.principals[principalID]
	if p == nil {
		p = &principal{keys: map[string]*rsa.PublicKey{}}
		s.principals[principalID] = p
	}
	p.keys[kid] = pub
}

// RemoveServicePrincipalKey disables a service principal key.
func (s *Server) RemoveServicePrincipalKey(principalID, kid string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if p := s.principals[principalID]; p != nil {
		delete(p.keys, kid)
	}
}

// SetRole grants or withdraws the right to encrypt and decrypt.
func (s *Server) SetRole(mayUse bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.mayUse = mayUse
}

// SetTokenLifetime sets expires_in of the access tokens issued from now on.
func (s *Server) SetTokenLifetime(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.tokenLife = d
}

// RevokeTokens makes every issued access token invalid.
func (s *Server) RevokeTokens() {
	s.mu.Lock()
	defer s.mu.Unlock()
	clear(s.tokens)
}

// FailNext makes the next n calls of op ("encrypt", "decrypt", "token", or
// "" for any) answer with status.
func (s *Server) FailNext(n int, op string, status int, header http.Header) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for range n {
		s.faults = append(s.faults, fault{op: op, status: status, header: header})
	}
}

// SetDelay makes every call wait before it answers.
func (s *Server) SetDelay(d time.Duration) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.delay = d
}

// Count returns how many calls of op arrived ("encrypt", "decrypt", "token").
func (s *Server) Count(op string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.counts[op]
}

// SeenAuthorization returns the Authorization headers of the KMS calls.
func (s *Server) SeenAuthorization() []string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]string(nil), s.seenAuth...)
}

func random(n int) []byte {
	b := make([]byte, n)
	_, _ = rand.Read(b)
	return b
}

func fail(w http.ResponseWriter, status int, code, msg string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(map[string]any{"is_fatal": true, "status": fmt.Sprintf("%d %s", status, http.StatusText(status)),
		"error_code": code, "error_msg": msg})
}

func (s *Server) serve(w http.ResponseWriter, r *http.Request) {
	op := ""
	switch {
	case r.URL.Path == TokenPath:
		op = "token"
	case strings.HasSuffix(r.URL.Path, "/encrypt"):
		op = "encrypt"
	case strings.HasSuffix(r.URL.Path, "/decrypt"):
		op = "decrypt"
	}
	s.mu.Lock()
	s.counts[op]++
	delay := s.delay
	var injected *fault
	for i, f := range s.faults {
		if f.op == "" || f.op == op {
			injected = &f
			s.faults = append(s.faults[:i:i], s.faults[i+1:]...)
			break
		}
	}
	s.mu.Unlock()
	if delay > 0 {
		select {
		case <-time.After(delay):
		case <-r.Context().Done():
			return
		}
	}
	if injected != nil {
		for k, v := range injected.header {
			w.Header()[k] = v
		}
		fail(w, injected.status, "injected", "an injected failure")
		return
	}
	if r.Method != http.MethodPost {
		fail(w, http.StatusMethodNotAllowed, "method_not_allowed", "POST only")
		return
	}
	if op == "token" {
		s.token(w, r)
		return
	}
	rest, ok := strings.CutPrefix(r.URL.Path, APIPath+"/kms/keys/")
	id, _, ok2 := strings.Cut(rest, "/")
	if !ok || !ok2 || op == "" {
		fail(w, http.StatusNotFound, "not_found", "no such resource")
		return
	}
	s.kms(w, r, op, id)
}

// token implements the JWT bearer grant (RFC 7523) of service principals.
func (s *Server) token(w http.ResponseWriter, r *http.Request) {
	oauthFail := func(desc string) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		_ = json.NewEncoder(w).Encode(map[string]string{"error": "invalid_grant", "error_description": desc})
	}
	if !strings.HasPrefix(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") || r.ParseForm() != nil {
		oauthFail("want a form")
		return
	}
	if r.PostForm.Get("grant_type") != "urn:ietf:params:oauth:grant-type:jwt-bearer" {
		oauthFail("unsupported grant_type")
		return
	}
	parts := strings.Split(r.PostForm.Get("assertion"), ".")
	if len(parts) != 3 {
		oauthFail("the assertion is not a JWT")
		return
	}
	var head struct{ Alg, Kid, Typ string }
	var claims struct {
		Iss, Sub, Aud string
		Iat, Exp      int64
	}
	hb, err1 := base64.RawURLEncoding.DecodeString(parts[0])
	cb, err2 := base64.RawURLEncoding.DecodeString(parts[1])
	sig, err3 := base64.RawURLEncoding.DecodeString(parts[2])
	if err1 != nil || err2 != nil || err3 != nil || json.Unmarshal(hb, &head) != nil || json.Unmarshal(cb, &claims) != nil {
		oauthFail("the assertion cannot be decoded")
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var pub *rsa.PublicKey
	if p := s.principals[claims.Iss]; p != nil {
		pub = p.keys[head.Kid]
	}
	now := time.Now().Unix()
	sum := sha256.Sum256([]byte(parts[0] + "." + parts[1]))
	switch {
	case head.Alg != "RS256" || head.Typ != "JWT":
		oauthFail("want an RS256 JWT")
	case pub == nil:
		oauthFail("unknown service principal or key")
	case rsa.VerifyPKCS1v15(pub, crypto.SHA256, sum[:], sig) != nil:
		oauthFail("bad signature")
	case claims.Sub != claims.Iss:
		oauthFail("iss and sub differ")
	case claims.Aud != s.URL+TokenPath:
		oauthFail("wrong audience")
	case claims.Iat > now+60 || claims.Exp <= now || claims.Exp-claims.Iat > 600:
		oauthFail("the assertion is expired, from the future, or lives too long")
	default:
		token := hex.EncodeToString(random(24))
		s.tokens[token] = time.Now().Add(s.tokenLife)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]any{"access_token": token, "token_type": "Bearer",
			"token_expired_at": time.Now().Add(s.tokenLife).UTC().Format(time.RFC3339Nano), "expires_in": int(s.tokenLife.Seconds())})
	}
}

func (s *Server) authorized(r *http.Request) bool {
	h := r.Header.Get("Authorization")
	if t, ok := strings.CutPrefix(h, "Bearer "); ok {
		exp, ok := s.tokens[t]
		return ok && time.Now().Before(exp)
	}
	if b, ok := strings.CutPrefix(h, "Basic "); ok {
		raw, err := base64.StdEncoding.DecodeString(b)
		return err == nil && s.basic[string(raw)]
	}
	return false
}

func (s *Server) kms(w http.ResponseWriter, r *http.Request, op, id string) {
	body, _ := io.ReadAll(io.LimitReader(r.Body, 1<<20))
	s.mu.Lock()
	defer s.mu.Unlock()
	s.seenAuth = append(s.seenAuth, r.Header.Get("Authorization"))
	if !s.authorized(r) {
		fail(w, http.StatusUnauthorized, "unauthorized", "the credentials were not accepted")
		return
	}
	if !s.mayUse {
		fail(w, http.StatusForbidden, "forbidden", "the credentials may not use KMS keys")
		return
	}
	k := s.keys[id]
	if k == nil {
		fail(w, http.StatusNotFound, "not_found", "no such KMS key")
		return
	}
	var in struct {
		Key struct{ Plain, Cipher, Algo string }
	}
	if json.Unmarshal(body, &in) != nil {
		fail(w, http.StatusBadRequest, "bad_request", "the body is not JSON")
		return
	}
	out := map[string]map[string]string{"Key": {}}
	switch op {
	case "encrypt":
		if k.state != Active {
			fail(w, http.StatusForbidden, "forbidden", "the key is "+k.state+" and cannot encrypt")
			return
		}
		plain, err := base64.StdEncoding.DecodeString(in.Key.Plain)
		if err != nil || len(plain) == 0 || in.Key.Algo != "" && in.Key.Algo != "aes-256-gcm" {
			fail(w, http.StatusBadRequest, "bad_request", "want base64 Plain and Algo aes-256-gcm")
			return
		}
		v := len(k.materials) - 1
		a := aead(k.materials[v])
		nonce := random(a.NonceSize())
		ct := append([]byte{byte(v)}, nonce...)
		out["Key"]["Cipher"] = base64.StdEncoding.EncodeToString(a.Seal(ct, nonce, plain, nil))
	case "decrypt":
		if k.state != Active && k.state != Restricted {
			fail(w, http.StatusForbidden, "forbidden", "the key is "+k.state+" and cannot decrypt")
			return
		}
		ct, err := base64.StdEncoding.DecodeString(in.Key.Cipher)
		if err != nil || len(in.Key.Cipher) > 3072 || len(ct) < 1+12 || int(ct[0]) >= len(k.materials) {
			fail(w, http.StatusBadRequest, "bad_request", "the ciphertext is not one of this key")
			return
		}
		a := aead(k.materials[ct[0]])
		plain, err := a.Open(nil, ct[1:1+a.NonceSize()], ct[1+a.NonceSize():], nil)
		if err != nil {
			fail(w, http.StatusBadRequest, "bad_request", "the ciphertext is not one of this key")
			return
		}
		out["Key"]["Plain"] = base64.StdEncoding.EncodeToString(plain)
	}
	w.Header().Set("Content-Type", "application/json")
	_ = json.NewEncoder(w).Encode(out)
}

func aead(material []byte) cipher.AEAD {
	b, _ := aes.NewCipher(material)
	a, _ := cipher.NewGCM(b)
	return a
}
