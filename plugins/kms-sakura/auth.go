// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

// authorizer makes the Authorization header of an API call.
type authorizer interface {
	// header returns the header's value.
	header(ctx context.Context) (string, error)
	// refused tells the authorizer that the API answered 401 to a value it
	// gave; it reports whether asking again may give another one.
	refused(value string) bool
}

// basicAuth signs in with an API key: the access token is the user name and
// its secret the password.
type basicAuth struct{ value string }

func newBasicAuth(k *apiKey) *basicAuth {
	return &basicAuth{value: "Basic " + base64.StdEncoding.EncodeToString([]byte(k.token+":"+k.secret))}
}

func (b *basicAuth) header(context.Context) (string, error) { return b.value, nil }
func (b *basicAuth) refused(string) bool                    { return false }

// bearerAuth signs in as a service principal: it signs a short-lived JWT
// with the principal's RSA key (RFC 7523), trades it for an access token and
// keeps that token until shortly before it expires.
type bearerAuth struct {
	sp       *servicePrincipal
	tokenURL string
	http     *http.Client
	now      func() time.Time

	mu      sync.Mutex
	value   string // "Bearer ..."
	expires time.Time
	// A refused sign-in is not repeated at once: every read of an object
	// would ask the token endpoint again.
	refusal      error
	refusedUntil time.Time
}

const (
	assertionLifetime = 5 * time.Minute // what the manual of the service uses
	tokenRenewBefore  = 60 * time.Second
	signInPause       = 10 * time.Second
	maxBody           = 64 << 10
)

func (b *bearerAuth) header(ctx context.Context) (string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.value != "" && b.now().Before(b.expires) {
		return b.value, nil
	}
	b.value = ""
	if b.refusal != nil && b.now().Before(b.refusedUntil) {
		return "", b.refusal
	}
	token, lifetime, err := b.issue(ctx)
	if err != nil {
		var ce *callError
		if errors.As(err, &ce) && !ce.temporary {
			b.refusal, b.refusedUntil = err, b.now().Add(signInPause)
		}
		return "", err
	}
	b.refusal = nil
	b.value = "Bearer " + token
	b.expires = b.now().Add(lifetime - tokenRenewBefore)
	return b.value, nil
}

func (b *bearerAuth) refused(value string) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.value == value {
		b.value = ""
	}
	return true
}

// assertion builds the signed JWT.
func (b *bearerAuth) assertion() (string, error) {
	enc := base64.RawURLEncoding.EncodeToString
	head, _ := json.Marshal(map[string]string{"alg": "RS256", "kid": b.sp.keyID, "typ": "JWT"})
	now := b.now()
	claims, _ := json.Marshal(map[string]any{
		"iss": b.sp.id, "sub": b.sp.id, "aud": b.tokenURL,
		"iat": now.Unix(), "exp": now.Add(assertionLifetime).Unix(),
	})
	signed := enc(head) + "." + enc(claims)
	sum := sha256.Sum256([]byte(signed))
	sig, err := rsa.SignPKCS1v15(rand.Reader, b.sp.key, crypto.SHA256, sum[:])
	if err != nil {
		return "", errors.New("cannot sign with the service principal key")
	}
	return signed + "." + enc(sig), nil
}

// issue asks the token endpoint for an access token.
func (b *bearerAuth) issue(ctx context.Context) (string, time.Duration, error) {
	jwt, err := b.assertion()
	if err != nil {
		return "", 0, err
	}
	form := url.Values{"grant_type": {"urn:ietf:params:oauth:grant-type:jwt-bearer"}, "assertion": {jwt}}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, b.tokenURL, strings.NewReader(form.Encode()))
	if err != nil {
		return "", 0, &callError{op: "sign in", detail: "bad token endpoint URL"}
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")
	res, err := b.http.Do(req)
	if err != nil {
		return "", 0, &callError{op: "sign in", detail: netErrorText(err), temporary: true}
	}
	defer res.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if res.StatusCode != http.StatusOK {
		e := &callError{op: "sign in", status: res.StatusCode, detail: errorText(body), temporary: temporaryStatus(res.StatusCode)}
		if !e.temporary {
			e.hint = fmt.Sprintf("check %s, %s and the private key, that the key is enabled, and that this machine's clock is right", envSPID, envSPKeyID)
		}
		return "", 0, e
	}
	var out struct {
		AccessToken string  `json:"access_token"`
		TokenType   string  `json:"token_type"`
		ExpiresIn   float64 `json:"expires_in"`
	}
	if err := json.Unmarshal(body, &out); err != nil || out.AccessToken == "" {
		return "", 0, &callError{op: "sign in", detail: "the token endpoint answered without an access token"}
	}
	if out.TokenType != "" && !strings.EqualFold(out.TokenType, "Bearer") {
		return "", 0, &callError{op: "sign in", detail: "the token endpoint issued a token that is not a Bearer token"}
	}
	if strings.ContainsAny(out.AccessToken, " \r\n") {
		return "", 0, &callError{op: "sign in", detail: "the token endpoint issued a malformed access token"}
	}
	lifetime := time.Duration(out.ExpiresIn * float64(time.Second))
	if lifetime <= 0 {
		lifetime = time.Hour
	}
	// A token that lives no longer than the margin is used once, in effect.
	if lifetime <= tokenRenewBefore {
		lifetime = tokenRenewBefore + time.Second
	}
	return out.AccessToken, lifetime, nil
}
