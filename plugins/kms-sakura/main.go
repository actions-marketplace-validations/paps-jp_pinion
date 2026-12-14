// SPDX-License-Identifier: MIT OR Apache-2.0

// Command pinion-kms-sakura is a kms/v1 gRPC plugin for Pinion: the keys of
// encrypted objects are sealed by a key of SAKURA Cloud KMS, so the objects
// can be read only while that key is enabled. See README.md.
//
//	pinion-kms-sakura          started by Pinion (runtime: grpc)
//	pinion-kms-sakura check    seal and open a key once with the settings in the environment
package main

import (
	"context"
	"fmt"
	"io"
	"os"
	"time"

	"github.com/paps-jp/pinion/sdk/go/plugin"
)

const version = "0.1.0" // pinion-plugin.yaml has the same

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
		svc = newService(cfg)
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
					plugin.Logf(1, "the check at start passed: sealed and opened a key with KMS key %s in %s", cfg.defaultKey, time.Since(start).Round(time.Millisecond))
				}
			}()
		}
	}
	plugin.Main()
}

func (c *config) summary() string {
	cache := "opened keys are not kept"
	if c.cacheTTL > 0 {
		cache = "opened keys are kept for " + c.cacheTTL.String()
	}
	return fmt.Sprintf("kms-sakura %s: API %s, signing in with %s, default KMS key %s, %d named key(s), %s",
		version, c.endpoint, c.authName(), c.defaultKey, len(c.keys), cache)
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
		ctx, cancel := context.WithTimeout(context.Background(), cfg.callTimeout)
		defer cancel()
		start := time.Now()
		if err := newService(cfg).check(ctx); err != nil {
			fmt.Fprintln(stderr, "FAILED:", err)
			return 1
		}
		fmt.Fprintf(stdout, "OK: sealed and opened a key with KMS key %s in %s\n", cfg.defaultKey, time.Since(start).Round(time.Millisecond))
		return 0
	}
	fmt.Fprintln(stderr, "usage: pinion-kms-sakura check | version\nWithout arguments it is a Pinion plugin (kms/v1): Pinion starts it. See README.md.")
	return 2
}
