// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hkdf"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/paps-jp/pinion/sdk/go/plugin"
)

// How a key is sealed.
//
// Pinion asks GenerateKey for the key-encryption key (KEK) of every new
// object and stores the sealed form in the object's metadata; every read
// hands the sealed form to Decrypt.
//
// The KMS takes seconds for an operation and works through its requests one
// at a time, so it cannot be asked for every object. The plugin keeps an
// intermediate key instead:
//
//   - The intermediate key is 32 random bytes the plugin makes. The KMS
//     encrypts it ("wraps" it); the plugin never stores it in the clear.
//
//   - A KEK is sealed with a key derived from the intermediate key, on this
//     machine: HKDF-SHA256(intermediate key, salt, info) gives an AES-256-GCM
//     key used for this one KEK. info and the associated data hold the key
//     ID and the object's context, so a sealed key opens only for the object
//     it was made for.
//
//   - The sealed form carries the wrapped intermediate key, so every object
//     can be opened with nothing but the KMS:
//
//     sakura-kms:v2:<resource ID of the KMS key>:<base64url of salt and sealed KEK>:<wrapped intermediate key>
//
// The plugin holds an opened intermediate key in memory only, and uses it
// for SAKURA_KMS_CACHE_TTL after the KMS last opened it. Then it asks the
// KMS again. So a suspended KMS key stops reads and writes within that
// time, and at once on a machine that was switched off. In the second half
// of that time a call also has the KMS open the key again in the
// background, so a busy server does not wait for the KMS and a short
// outage of the KMS goes unnoticed.
//
// The wrapped intermediate key is also kept in the plugin's data directory
// (PINION_PLUGIN_DATA_DIR), so a server keeps one intermediate key for each
// KMS key across restarts: the fewer there are, the fewer calls to the KMS.
const (
	sealPrefix = "sakura-kms:v2:"
	filePrefix = "sakura-kms:v2-intermediate:"
	keySize    = 32
	saltSize   = 32
	bindLabel  = "pinion-kms-sakura/v2 object"
	// What the KMS encrypts is the intermediate key followed by this mark,
	// so the plugin knows an opened key for one of its own.
	wrapLabel  = "pinion-kms-sakura/v2 intermediate"
	maxEntries = 256
)

var wrapMark = sha256.Sum256([]byte(wrapLabel))

func binding(keyID string, aad []byte) []byte {
	h := sha256.New()
	h.Write([]byte(bindLabel))
	h.Write([]byte{0})
	h.Write([]byte(keyID))
	h.Write([]byte{0})
	h.Write(aad)
	return h.Sum(nil)
}

// objectAEAD is the cipher that seals one KEK.
func objectAEAD(intermediate, salt, bind []byte) (cipher.AEAD, error) {
	k, err := hkdf.Key(sha256.New, intermediate, salt, string(bind), keySize)
	if err != nil {
		return nil, err
	}
	b, err := aes.NewCipher(k)
	if err != nil {
		return nil, err
	}
	return cipher.NewGCM(b)
}

func formatSealed(resourceID string, local []byte, wrapped string) []byte {
	return []byte(sealPrefix + resourceID + ":" + base64.RawURLEncoding.EncodeToString(local) + ":" + wrapped)
}

func parseSealed(sealed []byte) (resourceID string, local []byte, wrapped string, err error) {
	rest, ok := strings.CutPrefix(string(sealed), sealPrefix)
	if !ok {
		return "", nil, "", errors.New("sakura kms: this key was not sealed by the kms-sakura plugin (format 2)")
	}
	damaged := errors.New("sakura kms: the sealed key is damaged")
	// The wrapped key comes last: it is the service's text, whatever it holds.
	parts := strings.SplitN(rest, ":", 3)
	if len(parts) != 3 || !resourceIDRe.MatchString(parts[0]) || parts[2] == "" || len(parts[2]) > maxCipher {
		return "", nil, "", damaged
	}
	local, err = base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil || len(local) <= saltSize {
		return "", nil, "", damaged
	}
	return parts[0], local, parts[2], nil
}

// kmsAPI is the part of the KMS the service needs.
type kmsAPI interface {
	encrypt(ctx context.Context, keyID string, plain []byte) (string, error)
	decrypt(ctx context.Context, keyID, cipher string) ([]byte, error)
}

// service answers kms/v1.
type service struct {
	cfg     *config
	api     kmsAPI
	now     func() time.Time
	dataDir string // "": wrapped intermediate keys are not kept between runs

	mu      sync.Mutex
	opened  map[string]*intermediate // by resource ID and wrapped form
	current map[string]*intermediate // by resource ID: the one that seals new keys
	making  map[string]*sync.Mutex   // by resource ID: one current key is made at a time
}

// intermediate is an intermediate key and when the KMS last opened it.
type intermediate struct {
	resourceID, wrapped string

	mu         sync.Mutex // held while the KMS opens the key for a call that waits
	key        []byte     // nil: not open
	verified   time.Time  // when the KMS last opened it
	refreshing bool       // the KMS is opening it again in the background
	refreshAt  time.Time  // no background call before this
}

func newService(cfg *config, dataDir string) *service {
	return &service{cfg: cfg, api: newClient(cfg, newHTTPClient()), now: time.Now, dataDir: dataDir,
		opened: map[string]*intermediate{}, current: map[string]*intermediate{}, making: map[string]*sync.Mutex{}}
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

func (s *service) decrypt(r *plugin.DecryptRequest) (*plugin.DecryptResponse, error) {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.callTimeout)
	defer cancel()
	kek, err := s.openKey(ctx, r.KeyID, r.Ciphertext, r.Context)
	if err != nil {
		return nil, err
	}
	return &plugin.DecryptResponse{Plaintext: kek}, nil
}

func (s *service) newKey(ctx context.Context, keyID string, aad []byte) (kek, sealed []byte, err error) {
	resourceID, err := s.cfg.resolveKey(keyID)
	if err != nil {
		return nil, nil, err
	}
	im, key, err := s.currentKey(ctx, resourceID)
	if err != nil {
		return nil, nil, err
	}
	local := make([]byte, saltSize, saltSize+keySize+16)
	kek = make([]byte, keySize)
	if _, err := rand.Read(local); err != nil {
		return nil, nil, errors.New("sakura kms: no random numbers")
	}
	if _, err := rand.Read(kek); err != nil {
		return nil, nil, errors.New("sakura kms: no random numbers")
	}
	bind := binding(keyID, aad)
	a, err := objectAEAD(key, local, bind)
	if err != nil {
		return nil, nil, errors.New("sakura kms: cannot derive the sealing key")
	}
	// The derived key seals this one KEK, so the nonce may be constant.
	local = a.Seal(local, make([]byte, a.NonceSize()), kek, bind)
	return kek, formatSealed(resourceID, local, im.wrapped), nil
}

func (s *service) openKey(ctx context.Context, keyID string, sealed, aad []byte) ([]byte, error) {
	resourceID, local, wrapped, err := parseSealed(sealed)
	if err != nil {
		return nil, err
	}
	key, err := s.use(ctx, s.entry(resourceID, wrapped))
	if err != nil {
		return nil, err
	}
	bind := binding(keyID, aad)
	a, err := objectAEAD(key, local[:saltSize], bind)
	if err != nil {
		return nil, errors.New("sakura kms: cannot derive the sealing key")
	}
	kek, err := a.Open(nil, make([]byte, a.NonceSize()), local[saltSize:], bind)
	if err != nil || len(kek) != keySize {
		return nil, errors.New("sakura kms: the sealed key belongs to another object or key ID, or is damaged")
	}
	return kek, nil
}

// entry returns the record of a wrapped intermediate key.
func (s *service) entry(resourceID, wrapped string) *intermediate {
	id := resourceID + ":" + wrapped
	s.mu.Lock()
	defer s.mu.Unlock()
	if im := s.opened[id]; im != nil {
		return im
	}
	if len(s.opened) >= maxEntries {
		// Forget those not in use; they are opened again when needed.
		for k, im := range s.opened {
			if s.current[im.resourceID] != im {
				delete(s.opened, k)
			}
		}
	}
	im := &intermediate{resourceID: resourceID, wrapped: wrapped}
	s.opened[id] = im
	return im
}

// use returns a copy of the intermediate key, asking the KMS to open it
// unless the KMS did so within the time opened keys are kept.
func (s *service) use(ctx context.Context, im *intermediate) ([]byte, error) {
	im.mu.Lock()
	defer im.mu.Unlock()
	now := s.now()
	if im.key != nil && now.Before(im.verified.Add(s.cfg.cacheTTL)) {
		if !im.refreshing && !now.Before(im.verified.Add(s.cfg.cacheTTL/2)) && !now.Before(im.refreshAt) {
			im.refreshing = true
			im.refreshAt = now.Add(s.cfg.cacheTTL / 10)
			go s.refresh(im)
		}
		return bytes.Clone(im.key), nil
	}
	// From here the key in memory is not used: either the KMS opens the
	// wrapped form again, or the call fails.
	clear(im.key)
	im.key = nil
	key, err := s.unwrap(ctx, im)
	if err != nil {
		return nil, err
	}
	im.key, im.verified = key, s.now()
	return bytes.Clone(im.key), nil
}

// unwrap has the KMS open a wrapped intermediate key.
func (s *service) unwrap(ctx context.Context, im *intermediate) ([]byte, error) {
	plain, err := s.api.decrypt(ctx, im.resourceID, im.wrapped)
	if err != nil {
		return nil, err
	}
	if len(plain) != keySize+len(wrapMark) || subtle.ConstantTimeCompare(plain[keySize:], wrapMark[:]) != 1 {
		return nil, fmt.Errorf("sakura kms: key %s opened something that is not an intermediate key of this plugin", im.resourceID)
	}
	return bytes.Clone(plain[:keySize]), nil
}

// refresh has the KMS open the key again while it is still in use. If the
// KMS does not, nothing changes: the key in memory runs out at its time.
func (s *service) refresh(im *intermediate) {
	ctx, cancel := context.WithTimeout(context.Background(), s.cfg.callTimeout)
	defer cancel()
	asked := s.now()
	key, err := s.unwrap(ctx, im)
	im.mu.Lock()
	defer im.mu.Unlock()
	im.refreshing = false
	if err == nil && im.key != nil && subtle.ConstantTimeCompare(key, im.key) == 1 && asked.After(im.verified) {
		im.verified = asked
	}
}

// currentKey returns the intermediate key that seals new KEKs of a KMS
// key: the one of this run, else the one kept in the data directory, else a
// new one.
func (s *service) currentKey(ctx context.Context, resourceID string) (*intermediate, []byte, error) {
	s.mu.Lock()
	im := s.current[resourceID]
	making := s.making[resourceID]
	if making == nil {
		making = &sync.Mutex{}
		s.making[resourceID] = making
	}
	s.mu.Unlock()
	if im == nil {
		making.Lock()
		s.mu.Lock()
		im = s.current[resourceID]
		s.mu.Unlock()
		if im == nil {
			var err error
			if im, err = s.loadOrMake(ctx, resourceID); err != nil {
				making.Unlock()
				return nil, nil, err
			}
			s.mu.Lock()
			s.current[resourceID] = im
			s.mu.Unlock()
		}
		making.Unlock()
	}
	key, err := s.use(ctx, im)
	return im, key, err
}

func (s *service) keyFile(resourceID string) string {
	return filepath.Join(s.dataDir, "intermediate-"+resourceID+".wrapped")
}

func (s *service) loadOrMake(ctx context.Context, resourceID string) (*intermediate, error) {
	if s.dataDir != "" {
		raw, err := os.ReadFile(s.keyFile(resourceID))
		switch {
		case err == nil:
			wrapped, ok := strings.CutPrefix(strings.TrimSpace(string(raw)), filePrefix+resourceID+":")
			if !ok || wrapped == "" || len(wrapped) > maxCipher {
				return nil, fmt.Errorf("sakura kms: %s is not a wrapped intermediate key of KMS key %s; move it away to have a new one made", s.keyFile(resourceID), resourceID)
			}
			// Opened by use, like any other: a KMS key that is suspended
			// does not get a new intermediate key instead.
			return s.entry(resourceID, wrapped), nil
		case !errors.Is(err, os.ErrNotExist) && !errors.Is(err, syscall.ENOTDIR):
			return nil, fmt.Errorf("sakura kms: cannot read the wrapped intermediate key: %w", err)
		}
	}
	plain := make([]byte, keySize, keySize+len(wrapMark))
	if _, err := rand.Read(plain); err != nil {
		return nil, errors.New("sakura kms: no random numbers")
	}
	wrapped, err := s.api.encrypt(ctx, resourceID, append(plain, wrapMark[:]...))
	if err != nil {
		return nil, err
	}
	if strings.ContainsAny(wrapped, "\r\n") {
		return nil, &callError{op: "encrypt", keyID: resourceID, detail: "the API returned a ciphertext with a line break"}
	}
	if s.dataDir != "" {
		if err := writeFileAtomic(s.keyFile(resourceID), []byte(filePrefix+resourceID+":"+wrapped+"\n")); err != nil {
			// Not fatal: every object carries the wrapped key. The next run
			// makes another intermediate key.
			plugin.Logf(2, "cannot keep the wrapped intermediate key for the next run: %v", err)
		}
	}
	im := s.entry(resourceID, wrapped)
	im.mu.Lock()
	im.key, im.verified = plain[:keySize:keySize], s.now()
	im.mu.Unlock()
	return im, nil
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.tmp.%d", path, os.Getpid())
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

// forget makes the service ask the KMS before it uses any intermediate key
// again. Keys are handed out as copies, so a call under way is not harmed.
func (s *service) forget() {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, im := range s.opened {
		im.mu.Lock()
		clear(im.key)
		im.key = nil
		im.mu.Unlock()
	}
}

// check seals a key and opens it again through the KMS, as a write and,
// after a restart, a read of an object would.
func (s *service) check(ctx context.Context) error {
	probe := []byte("pinion-kms-sakura/check")
	kek, sealed, err := s.newKey(ctx, "", probe)
	if err != nil {
		return err
	}
	s.forget()
	got, err := s.openKey(ctx, "", sealed, probe)
	if err != nil {
		return err
	}
	if !bytes.Equal(got, kek) {
		return errors.New("sakura kms: a sealed key opened to another key")
	}
	return nil
}
