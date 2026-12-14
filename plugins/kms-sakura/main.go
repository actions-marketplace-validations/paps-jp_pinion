// SPDX-License-Identifier: MIT OR Apache-2.0

// Command pinion-kms-sakura is a kms/v1 gRPC plugin for Pinion: the keys of
// encrypted objects are sealed under a key of SAKURA Cloud KMS, so the
// objects can be read only while that key is enabled. See README.md.
//
//	pinion-kms-sakura          started by Pinion (runtime: grpc)
//	pinion-kms-sakura check    seal and open a key once with the settings in the environment
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/paps-jp/pinion/sdk/go/plugin"
)

const version = "0.2.0" // pinion-plugin.yaml has the same

func main() {
	if len(os.Args) > 1 {
		os.Exit(command(os.Args[1:], os.Getenv, os.Stdout, os.Stderr))
	}
	// A plugin that does not start would keep the server from starting
	// (PINION_KMS_PLUGIN must be loaded), and with it the objects that do
	// not need this plugin. So wrong settings are answered call by call.
	cfg, err := loadConfig(os.Getenv, os.ReadFile)
	var svc *service
	if err == nil {
		svc = newService(cfg, os.Getenv("PINION_PLUGIN_DATA_DIR"))
	}
	plugin.SetInfo("kms-sakura", version)
	plugin.HandleKMS(func(r *plugin.GenerateKeyRequest) (*plugin.GenerateKeyResponse, error) {
		if err != nil {
			return nil, fmt.Errorf("sakura kms: not configured: %w", err)
		}
		return svc.generate(r)
	}, func(r *plugin.DecryptRequest) (*plugin.DecryptResponse, error) {
		if err != nil {
			return nil, fmt.Errorf("sakura kms: not configured: %w", err)
		}
		return svc.decrypt(r)
	})
	if os.Getenv("PINION_PLUGIN_PROTOCOL") == "1" {
		if err != nil {
			plugin.Logf(3, "kms-sakura is not configured, objects it encrypts cannot be written or read: %v", err)
		} else {
			plugin.Logf(1, "%s", cfg.summary())
			go func() {
				ctx, cancel := context.WithTimeout(context.Background(), cfg.callTimeout)
				defer cancel()
				start := time.Now()
				if err := svc.check(ctx); err != nil {
					plugin.Logf(2, "the check at start failed, objects it encrypts cannot be written or read now: %v", err)
				} else {
					plugin.Logf(1, "the check at start passed: KMS key %s opened the intermediate key in %s", cfg.defaultKey, time.Since(start).Round(time.Millisecond))
				}
			}()
		}
	}
	plugin.Main()
}

func (c *config) summary() string {
	kept := "the KMS is asked for every object"
	if c.cacheTTL > 0 {
		kept = "an opened intermediate key is used for " + c.cacheTTL.String()
	}
	return fmt.Sprintf("kms-sakura %s: API %s, signing in with %s, default KMS key %s, %d named key(s), %s",
		version, c.endpoint, c.authName(), c.defaultKey, len(c.keys), kept)
}

// command runs the subcommands a person starts by hand.
func command(args []string, getenv func(string) string, stdout, stderr io.Writer) int {
	switch args[0] {
	case "version", "--version":
		fmt.Fprintln(stdout, "pinion-kms-sakura", version)
		return 0
	case "check":
		cfg, err := loadConfig(getenv, os.ReadFile)
		if err != nil {
			fmt.Fprintln(stderr, "not configured:", err)
			return 1
		}
		fmt.Fprintln(stdout, cfg.summary())
		// Without a data directory: the intermediate keys of a running
		// server are left alone, and the check has the KMS both wrap and
		// open a key.
		svc := newService(cfg, "")
		timed := &timedAPI{kmsAPI: svc.api}
		svc.api = timed
		ctx, cancel := context.WithTimeout(context.Background(), cfg.callTimeout)
		defer cancel()
		start := time.Now()
		err = timed.signIn(ctx)
		if err == nil {
			err = svc.check(ctx)
		}
		if err != nil {
			fmt.Fprintln(stderr, "FAILED:", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: sealed and opened a key with KMS key %s in %s\n", cfg.defaultKey, time.Since(start).Round(time.Millisecond))
		// What an object costs while the intermediate key is in memory.
		const objects = 1000
		start = time.Now()
		for range objects {
			_, sealed, err := svc.newKey(ctx, "", []byte("pinion-kms-sakura/check"))
			if err == nil {
				_, err = svc.openKey(ctx, "", sealed, []byte("pinion-kms-sakura/check"))
			}
			if err != nil {
				fmt.Fprintln(stderr, "FAILED:", err)
				return 1
			}
		}
		fmt.Fprintf(stdout, "timings: %s; then %d keys sealed and opened on this machine in %s\n",
			strings.Join(timed.steps, ", "), objects, time.Since(start).Round(time.Millisecond))
		return 0
	}
	fmt.Fprintln(stderr, "usage: pinion-kms-sakura check | version\nWithout arguments it is a Pinion plugin (kms/v1): Pinion starts it. See README.md.")
	return 2
}

// timedAPI notes how long each exchange with the service takes, for check.
type timedAPI struct {
	kmsAPI
	steps []string
}

func (t *timedAPI) note(step string, start time.Time) {
	t.steps = append(t.steps, step+" "+time.Since(start).Round(time.Millisecond).String())
}

// signIn gets the access token of a service principal before the first call,
// so its time is not counted as the call's. An API key needs no sign-in.
func (t *timedAPI) signIn(ctx context.Context) error {
	c, ok := t.kmsAPI.(*client)
	if !ok {
		return nil
	}
	if _, ok := c.auth.(*bearerAuth); !ok {
		return nil
	}
	defer t.note("sign in", time.Now())
	_, err := c.auth.header(ctx)
	return err
}

func (t *timedAPI) encrypt(ctx context.Context, keyID string, plain []byte) (string, error) {
	defer t.note("encrypt", time.Now())
	return t.kmsAPI.encrypt(ctx, keyID, plain)
}

func (t *timedAPI) decrypt(ctx context.Context, keyID, cipher string) ([]byte, error) {
	defer t.note("decrypt", time.Now())
	return t.kmsAPI.decrypt(ctx, keyID, cipher)
}
