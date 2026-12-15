// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/tls"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode"
)

// client calls the encrypt and decrypt operations of the KMS API:
//
//	POST {endpoint}/kms/keys/{id}/encrypt  {"Key":{"Plain":"<base64>","Algo":"aes-256-gcm"}} -> {"Key":{"Cipher":"..."}}
//	POST {endpoint}/kms/keys/{id}/decrypt  {"Key":{"Cipher":"..."}}                          -> {"Key":{"Plain":"<base64>"}}
type client struct {
	endpoint string
	http     *http.Client
	auth     authorizer

	attempts       int           // tries of one call
	attemptTimeout time.Duration // one HTTP exchange
	backoff        time.Duration // before the second try; grows threefold
}

// Only AES-256-GCM: the plugin relies on the ciphertext being authenticated
// (see seal.go), which the CBC mode does not give.
const algo = "aes-256-gcm"

// maxCipher is the longest ciphertext the decrypt operation accepts.
const maxCipher = 3072

func newHTTPClient() *http.Client {
	return &http.Client{
		Transport: &http.Transport{
			Proxy:                 nil, // the API is called directly; the plugin gets no proxy settings
			DialContext:           (&net.Dialer{Timeout: 5 * time.Second, KeepAlive: 30 * time.Second}).DialContext,
			TLSClientConfig:       &tls.Config{MinVersion: tls.VersionTLS12},
			TLSHandshakeTimeout:   5 * time.Second,
			ResponseHeaderTimeout: 10 * time.Second,
			ForceAttemptHTTP2:     true,
			MaxIdleConns:          32,
			MaxIdleConnsPerHost:   32,
			IdleConnTimeout:       90 * time.Second,
		},
		// A redirect would carry the credentials elsewhere.
		CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
	}
}

func newClient(c *config, hc *http.Client) *client {
	cl := &client{endpoint: c.endpoint, http: hc, attempts: 3, attemptTimeout: 5 * time.Second, backoff: 200 * time.Millisecond}
	if cl.attemptTimeout > c.callTimeout {
		cl.attemptTimeout = c.callTimeout
	}
	if c.servicePrincipal != nil {
		cl.auth = &bearerAuth{sp: c.servicePrincipal, tokenURL: c.tokenURL, http: hc, now: time.Now}
	} else {
		cl.auth = newBasicAuth(c.apiKey)
	}
	return cl
}

type keyBody struct {
	Key struct {
		Plain  string `json:"Plain,omitempty"`
		Cipher string `json:"Cipher,omitempty"`
		Algo   string `json:"Algo,omitempty"`
	} `json:"Key"`
}

// encrypt seals plain under the key and returns the ciphertext as the API
// gave it (an opaque string).
func (c *client) encrypt(ctx context.Context, keyID string, plain []byte) (string, error) {
	var in, out keyBody
	in.Key.Plain = base64.StdEncoding.EncodeToString(plain)
	in.Key.Algo = algo
	if err := c.call(ctx, "encrypt", keyID, &in, &out); err != nil {
		return "", err
	}
	if out.Key.Cipher == "" {
		return "", &callError{op: "encrypt", keyID: keyID, detail: "the API answered without a ciphertext"}
	}
	if len(out.Key.Cipher) > maxCipher {
		// It could not be handed back to decrypt: do not let an object be written with it.
		return "", &callError{op: "encrypt", keyID: keyID, detail: "the API returned a ciphertext longer than its decrypt operation accepts"}
	}
	return out.Key.Cipher, nil
}

// decrypt opens a ciphertext of encrypt.
func (c *client) decrypt(ctx context.Context, keyID, cipher string) ([]byte, error) {
	var in, out keyBody
	in.Key.Cipher = cipher
	if err := c.call(ctx, "decrypt", keyID, &in, &out); err != nil {
		return nil, err
	}
	plain, err := base64.StdEncoding.DecodeString(out.Key.Plain)
	if err != nil || len(plain) == 0 {
		return nil, &callError{op: "decrypt", keyID: keyID, detail: "the API answered without a plaintext"}
	}
	return plain, nil
}

// call runs one operation, trying again after failures that may pass: no
// answer, 429 and 5xx. ctx bounds the whole call.
func (c *client) call(ctx context.Context, op, keyID string, in, out *keyBody) error {
	body, _ := json.Marshal(in)
	url := c.endpoint + "/kms/keys/" + keyID + "/" + op
	wait := c.backoff
	reauthed := false
	var last *callError
	for try := 1; ; try++ {
		e := c.once(ctx, op, keyID, url, body, out, &reauthed)
		if e == nil {
			return nil
		}
		last = e
		if e.again {
			try-- // a fresh access token: not a failure of the service
			continue
		}
		if !e.temporary || try >= c.attempts {
			break
		}
		d := wait/2 + rand.N(wait) // 0.5x to 1.5x
		if e.retryAfter > d {
			d = min(e.retryAfter, 2*time.Second)
		}
		wait *= 3
		t := time.NewTimer(d)
		select {
		case <-ctx.Done():
			t.Stop()
			return last
		case <-t.C:
		}
	}
	return last
}

func (c *client) once(ctx context.Context, op, keyID, url string, body []byte, out *keyBody, reauthed *bool) *callError {
	if ctx.Err() != nil {
		return &callError{op: op, keyID: keyID, detail: "timed out"}
	}
	ctx, cancel := context.WithTimeout(ctx, c.attemptTimeout)
	defer cancel()
	authz, err := c.auth.header(ctx)
	if err != nil {
		var ce *callError
		if errors.As(err, &ce) {
			return ce
		}
		return &callError{op: "sign in", detail: "failed"}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return &callError{op: op, keyID: keyID, detail: "bad API URL"}
	}
	req.Header.Set("Authorization", authz)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "pinion-kms-sakura/"+version)
	res, err := c.http.Do(req)
	if err != nil {
		return &callError{op: op, keyID: keyID, detail: netErrorText(err), temporary: true}
	}
	defer res.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxBody))
	if res.StatusCode == http.StatusOK {
		if err != nil {
			return &callError{op: op, keyID: keyID, detail: netErrorText(err), temporary: true}
		}
		if json.Unmarshal(raw, out) != nil {
			return &callError{op: op, keyID: keyID, detail: "the API answered with something that is not JSON"}
		}
		return nil
	}
	e := &callError{op: op, keyID: keyID, status: res.StatusCode, detail: errorText(raw), temporary: temporaryStatus(res.StatusCode)}
	if s, err := strconv.Atoi(res.Header.Get("Retry-After")); err == nil && s > 0 {
		e.retryAfter = time.Duration(s) * time.Second
	}
	switch res.StatusCode {
	case http.StatusUnauthorized:
		// An access token can be withdrawn before it expires: get another, once.
		if c.auth.refused(authz) && !*reauthed {
			*reauthed, e.again = true, true
		}
		e.hint = "the service refused the credentials: check that the API key or the service principal key is enabled"
	case http.StatusNotFound:
		e.hint = "no such KMS key for these credentials: check the resource ID (" + envKeyID + ") and the project"
	case http.StatusBadRequest, http.StatusForbidden, http.StatusConflict, http.StatusLocked, http.StatusUnprocessableEntity:
		e.hint = "check in the control panel that the key is enabled (a suspended key neither encrypts nor decrypts; a restricted key only decrypts) and that the credentials may encrypt and decrypt with it"
	}
	return e
}

func temporaryStatus(code int) bool {
	return code == http.StatusTooManyRequests || code >= 500
}

// callError is a failed call. Its text holds no credentials: it is made of
// the operation, the key's resource ID, the status and a cleaned excerpt of
// the service's own message.
type callError struct {
	op, keyID  string
	status     int
	detail     string
	hint       string
	temporary  bool
	again      bool // try once more at once (a fresh access token)
	retryAfter time.Duration
}

func (e *callError) Error() string {
	var b strings.Builder
	b.WriteString("sakura kms: " + e.op)
	if e.keyID != "" {
		b.WriteString(" with key " + e.keyID)
	}
	b.WriteString(" failed")
	if e.status != 0 {
		fmt.Fprintf(&b, ": HTTP %d", e.status)
	}
	if e.detail != "" {
		b.WriteString(": " + e.detail)
	}
	if e.hint != "" {
		b.WriteString(" (" + e.hint + ")")
	}
	return b.String()
}

// netErrorText describes a failed exchange without the URL (errors of
// net/http quote it).
func netErrorText(err error) string {
	var ne net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &ne) && ne.Timeout():
		return "no answer in time"
	case errors.Is(err, context.Canceled):
		return "cancelled"
	}
	var dns *net.DNSError
	if errors.As(err, &dns) {
		return "cannot resolve the API host name"
	}
	var op *net.OpError
	if errors.As(err, &op) {
		return "cannot reach the API (" + op.Op + ")"
	}
	var tlsErr *tls.CertificateVerificationError
	if errors.As(err, &tlsErr) {
		return "the API's TLS certificate was not accepted"
	}
	return "the request failed"
}

// errorText picks the service's message out of an error body.
func errorText(raw []byte) string {
	var m map[string]any
	if json.Unmarshal(raw, &m) != nil {
		return ""
	}
	var parts []string
	for _, k := range []string{"error_code", "error", "title", "error_msg", "error_description", "message", "detail"} {
		if s, ok := m[k].(string); ok && s != "" {
			parts = append(parts, clip(s, 200))
		}
	}
	return strings.Join(parts, ": ")
}

// clip makes a string from outside fit for a log line.
func clip(s string, n int) string {
	s = strings.Map(func(r rune) rune {
		if unicode.IsControl(r) {
			return ' '
		}
		return r
	}, s)
	if r := []rune(s); len(r) > n {
		return string(r[:n]) + "..."
	}
	return s
}
