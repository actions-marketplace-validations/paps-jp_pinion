// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"net"
	"net/url"
	"regexp"
	"strings"
	"time"
)

// The settings, all environment variables. Pinion hands a gRPC plugin only
// the variables its manifest lists under permissions.secrets, so every name
// here is listed there too (TestManifestListsEveryVariable).
const (
	envKeyID       = "SAKURA_KMS_KEY_ID"
	envKeys        = "SAKURA_KMS_KEYS"
	envZone        = "SAKURA_KMS_ZONE"
	envEndpoint    = "SAKURA_KMS_ENDPOINT"
	envTokenURL    = "SAKURA_KMS_TOKEN_ENDPOINT"
	envSPID        = "SAKURA_KMS_SERVICE_PRINCIPAL_ID"
	envSPKeyID     = "SAKURA_KMS_SERVICE_PRINCIPAL_KEY_ID"
	envSPKeyFile   = "SAKURA_KMS_PRIVATE_KEY_FILE"
	envSPKey       = "SAKURA_KMS_PRIVATE_KEY"
	envToken       = "SAKURA_KMS_ACCESS_TOKEN"
	envSecret      = "SAKURA_KMS_ACCESS_TOKEN_SECRET"
	envSecretFile  = "SAKURA_KMS_ACCESS_TOKEN_SECRET_FILE"
	envCacheTTL    = "SAKURA_KMS_CACHE_TTL"
	envCallTimeout = "SAKURA_KMS_TIMEOUT"
)

var envNames = []string{envKeyID, envKeys, envZone, envEndpoint, envTokenURL, envSPID, envSPKeyID, envSPKeyFile, envSPKey,
	envToken, envSecret, envSecretFile, envCacheTTL, envCallTimeout}

const (
	defaultZone        = "is1a"
	defaultTokenURL    = "https://secure.sakura.ad.jp/cloud/api/iam/1.0/service-principals/oauth2/token"
	defaultCallTimeout = 10 * time.Second
	maxCallTimeout     = 60 * time.Second
	defaultCacheTTL    = 5 * time.Minute
	maxCacheTTL        = time.Hour
)

// config is what the plugin was told to do.
type config struct {
	endpoint   string            // API root without a trailing slash (".../api/cloud/1.1")
	tokenURL   string            // service principals: where an access token is issued
	defaultKey string            // resource ID of the key used when a request names none
	keys       map[string]string // SSE-KMS key ID -> resource ID

	// One of the two ways to sign in.
	servicePrincipal *servicePrincipal
	apiKey           *apiKey

	cacheTTL    time.Duration // how long an opened intermediate key is used; 0: the KMS is asked for every call
	callTimeout time.Duration // the whole of one GenerateKey or Decrypt, retries included
}

type servicePrincipal struct {
	id, keyID string
	key       *rsa.PrivateKey
}

type apiKey struct{ token, secret string }

var (
	resourceIDRe = regexp.MustCompile(`^[0-9]{1,32}$`)
	zoneRe       = regexp.MustCompile(`^[a-z0-9]{2,16}$`)
	keyNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
)

// loadConfig reads the settings. Its errors name variables, never values.
func loadConfig(getenv func(string) string, readFile func(string) ([]byte, error)) (*config, error) {
	get := func(name string) string { return strings.TrimSpace(getenv(name)) }
	c := &config{keys: map[string]string{}, tokenURL: defaultTokenURL, cacheTTL: defaultCacheTTL, callTimeout: defaultCallTimeout}

	c.defaultKey = get(envKeyID)
	if c.defaultKey == "" {
		return nil, fmt.Errorf("%s is not set: the resource ID of the KMS key (12 digits, shown in the control panel)", envKeyID)
	}
	if !resourceIDRe.MatchString(c.defaultKey) {
		return nil, fmt.Errorf("%s must be the resource ID of the KMS key (digits only), not its name", envKeyID)
	}
	if v := get(envKeys); v != "" {
		for _, pair := range strings.Split(v, ",") {
			name, id, ok := strings.Cut(strings.TrimSpace(pair), "=")
			name, id = strings.TrimSpace(name), strings.TrimSpace(id)
			if !ok || !keyNameRe.MatchString(name) || !resourceIDRe.MatchString(id) {
				return nil, fmt.Errorf("%s: want NAME=RESOURCE_ID pairs separated by commas (e.g. team-a=110000000001,team-b=110000000002)", envKeys)
			}
			if _, dup := c.keys[name]; dup {
				return nil, fmt.Errorf("%s names %q twice", envKeys, name)
			}
			c.keys[name] = id
		}
	}

	zone := get(envZone)
	if zone == "" {
		zone = defaultZone
	}
	if !zoneRe.MatchString(zone) {
		return nil, fmt.Errorf("%s must be a zone name such as is1a or tk1b", envZone)
	}
	c.endpoint = "https://secure.sakura.ad.jp/cloud/zone/" + zone + "/api/cloud/1.1"
	if v := get(envEndpoint); v != "" {
		if err := checkURL(v); err != nil {
			return nil, fmt.Errorf("%s: %w", envEndpoint, err)
		}
		c.endpoint = strings.TrimRight(v, "/")
	}
	if v := get(envTokenURL); v != "" {
		if err := checkURL(v); err != nil {
			return nil, fmt.Errorf("%s: %w", envTokenURL, err)
		}
		c.tokenURL = v
	}

	var err error
	if v := get(envCacheTTL); v != "" {
		if c.cacheTTL, err = time.ParseDuration(v); err != nil || c.cacheTTL < 0 || c.cacheTTL > maxCacheTTL {
			return nil, fmt.Errorf("%s must be a duration from 0 to %s (e.g. 5m); with 0 the KMS is asked for every object", envCacheTTL, maxCacheTTL)
		}
	}
	if v := get(envCallTimeout); v != "" {
		if c.callTimeout, err = time.ParseDuration(v); err != nil || c.callTimeout < time.Second || c.callTimeout > maxCallTimeout {
			return nil, fmt.Errorf("%s must be a duration from 1s to %s (e.g. 10s); keep limits.timeout in pinion-plugin.yaml above it", envCallTimeout, maxCallTimeout)
		}
	}

	// Signing in: a service principal or an API key, not both.
	spSet := get(envSPID) != "" || get(envSPKeyID) != "" || get(envSPKeyFile) != "" || get(envSPKey) != ""
	akSet := get(envToken) != "" || get(envSecret) != "" || get(envSecretFile) != ""
	switch {
	case spSet && akSet:
		return nil, fmt.Errorf("both a service principal (%s...) and an API key (%s...) are set: keep one", envSPID, envToken)
	case spSet:
		if c.servicePrincipal, err = loadServicePrincipal(get, getenv, readFile); err != nil {
			return nil, err
		}
	case akSet:
		if c.apiKey, err = loadAPIKey(get, readFile); err != nil {
			return nil, err
		}
	default:
		return nil, fmt.Errorf("no credentials: set a service principal (%s, %s, %s) or an API key (%s, %s)",
			envSPID, envSPKeyID, envSPKeyFile, envToken, envSecret)
	}
	return c, nil
}

func loadServicePrincipal(get, getenv func(string) string, readFile func(string) ([]byte, error)) (*servicePrincipal, error) {
	sp := &servicePrincipal{id: get(envSPID), keyID: get(envSPKeyID)}
	if !resourceIDRe.MatchString(sp.id) {
		return nil, fmt.Errorf("%s must be the resource ID of the service principal (digits only)", envSPID)
	}
	if sp.keyID == "" || strings.ContainsAny(sp.keyID, "\"\\\r\n") {
		return nil, fmt.Errorf("%s must be the KID of the service principal key (shown on the key's page in the control panel)", envSPKeyID)
	}
	file, inline := get(envSPKeyFile), getenv(envSPKey)
	var raw []byte
	switch {
	case file != "" && strings.TrimSpace(inline) != "":
		return nil, fmt.Errorf("both %s and %s are set: keep one", envSPKeyFile, envSPKey)
	case file != "":
		b, err := readFile(file)
		if err != nil {
			return nil, fmt.Errorf("%s: cannot read the private key file: %w", envSPKeyFile, err)
		}
		raw = b
	case strings.TrimSpace(inline) != "":
		// A variable cannot always hold line breaks: accept them written as \n.
		raw = []byte(strings.ReplaceAll(inline, `\n`, "\n"))
	default:
		return nil, fmt.Errorf("the private key of the service principal key is missing: set %s (a PEM file) or %s", envSPKeyFile, envSPKey)
	}
	key, err := parseRSAPrivateKey(raw)
	if err != nil {
		name := envSPKeyFile
		if file == "" {
			name = envSPKey
		}
		return nil, fmt.Errorf("%s: %w", name, err)
	}
	sp.key = key
	return sp, nil
}

// parseRSAPrivateKey reads a PEM private key, PKCS #8 ("PRIVATE KEY") or
// PKCS #1 ("RSA PRIVATE KEY"). Its errors never quote the input.
func parseRSAPrivateKey(raw []byte) (*rsa.PrivateKey, error) {
	for {
		var block *pem.Block
		if block, raw = pem.Decode(raw); block == nil {
			return nil, errors.New("no PEM private key found (want the unencrypted RSA private key whose public key was registered as the service principal key)")
		}
		var key *rsa.PrivateKey
		switch block.Type {
		case "PRIVATE KEY":
			k, err := x509.ParsePKCS8PrivateKey(block.Bytes)
			if err != nil {
				return nil, errors.New("the PKCS #8 private key cannot be parsed")
			}
			rk, ok := k.(*rsa.PrivateKey)
			if !ok {
				return nil, errors.New("the private key is not an RSA key (service principal keys are RSA, 2048 to 4096 bits)")
			}
			key = rk
		case "RSA PRIVATE KEY":
			if block.Headers["Proc-Type"] != "" {
				return nil, errors.New("the private key is encrypted with a passphrase; store it unencrypted in a file only the server can read")
			}
			k, err := x509.ParsePKCS1PrivateKey(block.Bytes)
			if err != nil {
				return nil, errors.New("the PKCS #1 private key cannot be parsed")
			}
			key = k
		case "ENCRYPTED PRIVATE KEY":
			return nil, errors.New("the private key is encrypted with a passphrase; store it unencrypted in a file only the server can read")
		default:
			continue // a certificate or public key before the private key
		}
		if key.N.BitLen() < 2048 {
			return nil, errors.New("the RSA key is shorter than 2048 bits")
		}
		return key, nil
	}
}

func loadAPIKey(get func(string) string, readFile func(string) ([]byte, error)) (*apiKey, error) {
	ak := &apiKey{token: get(envToken), secret: get(envSecret)}
	if file := get(envSecretFile); file != "" {
		if ak.secret != "" {
			return nil, fmt.Errorf("both %s and %s are set: keep one", envSecret, envSecretFile)
		}
		b, err := readFile(file)
		if err != nil {
			return nil, fmt.Errorf("%s: cannot read the file: %w", envSecretFile, err)
		}
		ak.secret = strings.TrimSpace(string(b))
	}
	if ak.token == "" || ak.secret == "" {
		return nil, fmt.Errorf("an API key needs both %s and %s (or %s)", envToken, envSecret, envSecretFile)
	}
	if strings.ContainsAny(ak.token, ":\r\n") || strings.ContainsAny(ak.secret, "\r\n") {
		return nil, fmt.Errorf("%s or %s holds a character an API key never has", envToken, envSecret)
	}
	return ak, nil
}

// checkURL accepts https URLs, and plain http only for this machine (a mock
// in tests): credentials must not cross a network unencrypted.
func checkURL(s string) error {
	u, err := url.Parse(s)
	if err != nil || u.Host == "" {
		return errors.New("not a URL")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return errors.New("the URL must not hold credentials, a query or a fragment")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		host := u.Hostname()
		if ip := net.ParseIP(host); host == "localhost" || ip != nil && ip.IsLoopback() {
			return nil
		}
		return errors.New("plain http is accepted only for this machine (127.0.0.1); use https")
	}
	return errors.New("the URL must start with https://")
}

// resolveKey maps the key ID of an S3 request to a KMS key's resource ID.
func (c *config) resolveKey(keyID string) (string, error) {
	keyID = strings.TrimPrefix(keyID, "arn:aws:kms:")
	if keyID == "" {
		return c.defaultKey, nil
	}
	if id, ok := c.keys[keyID]; ok {
		return id, nil
	}
	// A resource ID is accepted as it is, if it is one this plugin was given.
	if keyID == c.defaultKey {
		return keyID, nil
	}
	for _, id := range c.keys {
		if id == keyID {
			return keyID, nil
		}
	}
	return "", fmt.Errorf("unknown KMS key %q: add it to %s as NAME=RESOURCE_ID, or leave the key ID out to use %s", clip(keyID, 64), envKeys, envKeyID)
}

// authName says how the plugin signs in (for logs).
func (c *config) authName() string {
	if c.servicePrincipal != nil {
		return "service principal"
	}
	return "API key"
}
