// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/paps-jp/pinion/sdk/go/plugin"
)

// How a key is sealed.
//
// Pinion asks GenerateKey for the key-encryption key (KEK) of every new
// object and stores the sealed form in the object's metadata; every read
// hands the sealed form to Decrypt. The KMS has no operation that makes a
// data key, so the plugin makes the 32 random bytes itself and has the KMS
// encrypt them.
//
// The encrypt operation takes no associated data, but kms/v1 wants a sealed
// key to open only for the object it was made for. So the plaintext sent to
// the KMS is
//
//	KEK (32 bytes) || SHA-256("pinion-kms-sakura/v1" 0 keyID 0 context) (32 bytes)
//
// and Decrypt returns the KEK only when the second half matches the request.
// AES-256-GCM on the KMS side keeps the two halves together.
//
// The sealed form is text:
//
//	sakura-kms:v1:<resource ID of the KMS key>:<ciphertext as the API returned it>
//
// The resource ID travels with the object, so objects stay readable after
// SAKURA_KMS_KEY_ID or SAKURA_KMS_KEYS point elsewhere.
const (
	sealPrefix = "sakura-kms:v1:"
	kekSize    = 32
	bindLabel  = "pinion-kms-sakura/v1"
)

func binding(keyID string, aad []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write([]byte(bindLabel))
	h.Write([]byte{0})
	h.Write([]byte(keyID))
	h.Write([]byte{0})
	h.Write(aad)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func formatSealed(resourceID, cipher string) []byte {
	return []byte(sealPrefix + resourceID + ":" + cipher)
}

func parseSealed(sealed []byte) (resourceID, cipher string, err error) {
	rest, ok := bytes.CutPrefix(sealed, []byte(sealPrefix))
	if !ok {
		return "", "", errors.New("sakura kms: this key was not sealed by the kms-sakura plugin (version 1)")
	}
	id, c, ok := bytes.Cut(rest, []byte(":"))
	if !ok || !resourceIDRe.Match(id) || len(c) == 0 || len(c) > maxCipher {
		return "", "", errors.New("sakura kms: the sealed key is damaged")
	}
	return string(id), string(c), nil
}

// kmsAPI is the part of the KMS the service needs.
type kmsAPI interface {
	encrypt(ctx context.Context, keyID string, plain []byte) (string, error)
	decrypt(ctx context.Context, keyID, cipher string) ([]byte, error)
}

// service answers kms/v1.
type service struct {
	cfg   *config
	api   kmsAPI
	cache *keyCache // nil: nothing is kept
}

func newService(cfg *config) *service {
	s := &service{cfg: cfg, api: newClient(cfg, newHTTPClient())}
	if cfg.cacheTTL > 0 {
		s.cache = newKeyCache(cfg.cacheTTL, 4096, time.Now)
	}
	return s
}

func (s *service) generate(r *plugin.GenerateKeyRequest) (*plugin.GenerateKeyResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.callTimeout)
	defer cancel()
	kek, sealed, err := s.newKey(ctx, r.KeyID, r.Context)
	if err != nil {
		return nil, err
	}
	return &plugin.GenerateKeyResponse{Plaintext: kek, Ciphertext: sealed}, nil
}

func (s *service) newKey(ctx context.Context, keyID string, aad []byte) (kek, sealed []byte, err error) {
	resourceID, err := s.cfg.resolveKey(keyID)
	if err != nil {
		return nil, nil, err
	}
	plain := make([]byte, kekSize, kekSize+sha256.Size)
	if _, err := rand.Read(plain); err != nil {
		return nil, nil, errors.New("sakura kms: no random numbers")
	}
	bind := binding(keyID, aad)
	cipher, err := s.api.encrypt(ctx, resourceID, append(plain, bind[:]...))
	if err != nil {
		return nil, nil, err
	}
	return plain[:kekSize:kekSize], formatSealed(resourceID, cipher), nil
}

func (s *service) decrypt(r *plugin.DecryptRequest) (*plugin.DecryptResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.callTimeout)
	defer cancel()
	kek, err := s.openKey(ctx, r.KeyID, r.Ciphertext, r.Context)
	if err != nil {
		return nil, err
	}
	return &plugin.DecryptResponse{Plaintext: kek}, nil
}

func (s *service) openKey(ctx context.Context, keyID string, sealed, aad []byte) ([]byte, error) {
	resourceID, cipher, err := parseSealed(sealed)
	if err != nil {
		return nil, err
	}
	bind := binding(keyID, aad)
	var slot [sha256.Size]byte
	if s.cache != nil {
		slot = cacheSlot(bind, sealed)
		if kek, ok := s.cache.get(slot); ok {
			return kek, nil
		}
	}
	plain, err := s.api.decrypt(ctx, resourceID, cipher)
	if err != nil {
		return nil, err
	}
	if len(plain) != kekSize+sha256.Size {
		return nil, fmt.Errorf("sakura kms: key %s opened to %d bytes, not a key this plugin sealed", resourceID, len(plain))
	}
	if subtle.ConstantTimeCompare(plain[kekSize:], bind[:]) != 1 {
		return nil, errors.New("sakura kms: the sealed key belongs to another object or key ID")
	}
	kek := plain[:kekSize:kekSize]
	if s.cache != nil {
		s.cache.put(slot, kek)
	}
	return kek, nil
}

// check seals and opens a key with the default KMS key, as a write and a
// read of an object would.
func (s *service) check(ctx context.Context) error {
	probe := []byte("pinion-kms-sakura/check")
	kek, sealed, err := s.newKey(ctx, "", probe)
	if err != nil {
		return err
	}
	resourceID, cipher, err := parseSealed(sealed)
	if err != nil {
		return err
	}
	plain, err := s.api.decrypt(ctx, resourceID, cipher) // not through the cache
	if err != nil {
		return err
	}
	bind := binding("", probe)
	if len(plain) != kekSize+sha256.Size || !bytes.Equal(plain[:kekSize], kek) || !bytes.Equal(plain[kekSize:], bind[:]) {
		return errors.New("sakura kms: the KMS opened a key to something else than was sealed")
	}
	return nil
}

// keyCache keeps opened keys for a short time (SAKURA_KMS_CACHE_TTL). It is
// off unless asked for: while a key is kept, suspending the KMS key does not
// stop reads of that object.
type keyCache struct {
	ttl time.Duration
	max int
	now func() time.Time

	mu sync.Mutex
	m  map[[sha256.Size]byte]cached
}

type cached struct {
	kek     [kekSize]byte
	expires time.Time
}

func newKeyCache(ttl time.Duration, max int, now func() time.Time) *keyCache {
	return &keyCache{ttl: ttl, max: max, now: now, m: map[[sha256.Size]byte]cached{}}
}

// cacheSlot names a sealed key together with what it is bound to.
func cacheSlot(bind [sha256.Size]byte, sealed []byte) [sha256.Size]byte {
	h := sha256.New()
	h.Write(bind[:])
	h.Write(sealed)
	var out [sha256.Size]byte
	h.Sum(out[:0])
	return out
}

func (c *keyCache) get(slot [sha256.Size]byte) ([]byte, bool) {
	c.mu.Lock()
	defer c.mu.Unlock()
	e, ok := c.m[slot]
	if !ok {
		return nil, false
	}
	if !c.now().Before(e.expires) {
		delete(c.m, slot)
		return nil, false
	}
	return bytes.Clone(e.kek[:]), true
}

func (c *keyCache) put(slot [sha256.Size]byte, kek []byte) {
	c.mu.Lock()
	defer c.mu.Unlock()
	now := c.now()
	if len(c.m) >= c.max {
		for k, e := range c.m {
			if !now.Before(e.expires) {
				delete(c.m, k)
			}
		}
		for k := range c.m { // still full: make room, whichever entries go
			if len(c.m) < c.max {
				break
			}
			delete(c.m, k)
		}
	}
	e := cached{expires: now.Add(c.ttl)}
	copy(e.kek[:], kek)
	c.m[slot] = e
}
