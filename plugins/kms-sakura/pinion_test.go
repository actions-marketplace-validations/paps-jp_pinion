// SPDX-License-Identifier: MIT OR Apache-2.0

package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/paps-jp/pinion/plugins/kms-sakura/internal/sakuramock"
)

// TestWithPinion builds Pinion and the plugin, starts a server that uses
// the plugin against the mock API, and writes and reads encrypted objects
// through it: the whole path of a real deployment but the service itself.
func TestWithPinion(t *testing.T) {
	if testing.Short() {
		t.Skip("builds and starts a Pinion server")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(root, "cmd", "pinion")); err != nil {
		t.Skip("the Pinion sources are not next to this plugin")
	}
	exe := ""
	if runtime.GOOS == "windows" {
		exe = ".exe"
	}
	tmp := t.TempDir()
	pinion := filepath.Join(tmp, "pinion"+exe)
	pluginDir := filepath.Join(tmp, "plugins", "kms-sakura")
	if err := os.MkdirAll(pluginDir, 0o755); err != nil {
		t.Fatal(err)
	}
	build := func(dir, out string) {
		t.Helper()
		cmd := exec.Command("go", "build", "-o", out, ".")
		cmd.Dir = dir
		cmd.Env = append(os.Environ(), "CGO_ENABLED=0")
		if b, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("go build in %s: %v\n%s", dir, err, b)
		}
	}
	build(filepath.Join(root, "cmd", "pinion"), pinion)
	build(".", filepath.Join(pluginDir, "pinion-kms-sakura"+exe))
	man, err := os.ReadFile("pinion-plugin.yaml")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(pluginDir, "pinion-plugin.yaml"), man, 0o644); err != nil {
		t.Fatal(err)
	}

	m := newMock(t)
	keyFile := filepath.Join(tmp, "sp.pem")
	if err := os.WriteFile(keyFile, []byte(pkcs8PEM(t, testRSA())), 0o600); err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	addr := ln.Addr().String()
	ln.Close()
	const user, pass = "pinion-test", "pinion-test-password"
	data := filepath.Join(tmp, "data")
	env := append(os.Environ(),
		"PINION_CONFIG_DIR="+filepath.Join(tmp, "config"),
		"PINION_HOST_srv=http://"+user+":"+pass+"@"+addr,
		"PINION_ROOT_USER="+user, "PINION_ROOT_PASSWORD="+pass,
		"PINION_BUNDLED_PLUGINS=off", "PINION_LAN_DISCOVERY=off",
		"PINION_PLUGINS_DIR="+filepath.Join(tmp, "plugins"), "PINION_KMS_PLUGIN=kms-sakura",
		envKeyID+"="+keyA, envKeys+"=team-b="+keyB,
		envEndpoint+"="+m.APIURL(), envTokenURL+"="+m.TokenURL(),
		envSPID+"="+principalID, envSPKeyID+"="+kid, envSPKeyFile+"="+keyFile,
		// Short, so the test sees a suspended key take effect.
		envCacheTTL+"=2s",
	)
	run := func(args ...string) (string, error) {
		ctx, cancel := context.WithTimeout(context.Background(), time.Minute)
		defer cancel()
		cmd := exec.CommandContext(ctx, pinion, args...)
		cmd.Env = env
		out, err := cmd.CombinedOutput()
		return string(out), err
	}
	must := func(args ...string) string {
		t.Helper()
		out, err := run(args...)
		if err != nil {
			t.Fatalf("pinion %s: %v\n%s", strings.Join(args, " "), err, out)
		}
		return out
	}

	// The contract checks of kms/v1, as `pinion plugin test` runs them.
	out := must("plugin", "test", "--no-build", pluginDir)
	for _, check := range []string{"generates a 32-byte key", "decrypts what it sealed", "binds keys to their context"} {
		if !strings.Contains(out, check) {
			t.Fatalf("pinion plugin test did not run %q:\n%s", check, out)
		}
	}
	t.Logf("pinion plugin test:\n%s", out)
	wrappedBefore := m.Count("encrypt") // the checks made an intermediate key of their own

	var log syncBuffer
	var server *exec.Cmd
	startServer := func() {
		t.Helper()
		server = exec.Command(pinion, "server", data, "--address", addr, "--console-address", "off", "--no-alias")
		server.Env = env
		server.Stdout, server.Stderr = &log, &log
		if err := server.Start(); err != nil {
			t.Fatal(err)
		}
		if out, err := run("wait", "--timeout", "30s", "srv"); err != nil {
			t.Fatalf("the server did not come up: %v\n%s\n%s", err, out, log.String())
		}
	}
	stopServer := func() {
		if server != nil && server.Process != nil {
			_ = server.Process.Kill()
			_, _ = server.Process.Wait()
		}
	}
	startServer()
	t.Cleanup(func() {
		stopServer()
		if t.Failed() {
			t.Logf("server log:\n%s", log.String())
		}
	})
	if out := must("plugin", "status", "srv"); !strings.Contains(out, "kms-sakura") {
		t.Fatalf("pinion plugin status:\n%s", out)
	}

	// Distinct contents, large enough to span several 64 KiB packages.
	const marker = "PLAINTEXT-MARKER-pinion-kms-sakura"
	body := make([]byte, 300_000)
	_, _ = rand.Read(body)
	copy(body[1000:], marker)
	src := filepath.Join(tmp, "src.bin")
	if err := os.WriteFile(src, body, 0o600); err != nil {
		t.Fatal(err)
	}
	fetch := func(object string) ([]byte, error) {
		dst := filepath.Join(tmp, "got.bin")
		_ = os.Remove(dst)
		if out, err := run("cp", object, dst); err != nil {
			return nil, fmt.Errorf("%v: %s", err, out)
		}
		return os.ReadFile(dst)
	}
	same := func(object string) {
		t.Helper()
		got, err := fetch(object)
		if err != nil {
			t.Fatalf("read %s: %v", object, err)
		}
		if !bytes.Equal(got, body) {
			t.Fatalf("%s: read %d bytes that differ from the %d written", object, len(got), len(body))
		}
	}

	// SSE-S3 by the bucket's default: the default KMS key.
	must("mb", "srv/enc")
	must("encrypt", "set", "srv/enc", "s3")
	must("cp", src, "srv/enc/a.bin")
	same("srv/enc/a.bin")
	// SSE-KMS with a named key: the KMS key SAKURA_KMS_KEYS maps it to.
	must("mb", "srv/team")
	must("encrypt", "set", "srv/team", "kms:team-b")
	must("cp", src, "srv/team/b.bin")
	same("srv/team/b.bin")
	// The KMS wrapped one intermediate key for each of its keys, and opened
	// the first in the check at start. More objects do not ask it to wrap more.
	for i := range 10 {
		must("cp", src, fmt.Sprintf("srv/enc/more-%d.bin", i))
	}
	same("srv/enc/more-9.bin")
	if n := m.Count("encrypt") - wrappedBefore; n != 2 || m.Count("decrypt") < 1 {
		t.Fatalf("calls to the KMS by the server: encrypt %d, decrypt %d; want 2 and at least 1", n, m.Count("decrypt"))
	}
	for _, id := range []string{keyA, keyB} {
		kept := filepath.Join(data, ".pinion.sys", "plugin-data", "kms-sakura", "intermediate-"+id+".wrapped")
		if b, err := os.ReadFile(kept); err != nil || !bytes.HasPrefix(b, []byte(filePrefix+id+":")) {
			t.Fatalf("the wrapped intermediate key of %s is not kept: %v %q", id, err, clip(string(b), 60))
		}
	}

	// On disk: no plaintext, and metadata that names the plugin and both keys.
	var files, sealedA, sealedB int
	err = filepath.Walk(data, func(p string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return nil // a file the running server holds open
		}
		files++
		if bytes.Contains(b, []byte(marker)) {
			t.Errorf("%s holds the plaintext", p)
		}
		if bytes.Contains(b, []byte(`"kmsPlugin":"kms-sakura"`)) {
			if bytes.Contains(b, sealedPrefix(keyA)) {
				sealedA++
			}
			if bytes.Contains(b, sealedPrefix(keyB)) {
				sealedB++
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if sealedA == 0 || sealedB == 0 {
		t.Fatalf("of %d files under the data directory, %d name KMS key %s and %d name %s; want both", files, sealedA, keyA, sealedB, keyB)
	}

	// Suspending the KMS key stops reads and writes once the opened
	// intermediate key has run out; the other key works on.
	m.SetState(keyA, sakuramock.Suspended)
	time.Sleep(2500 * time.Millisecond)
	if _, err := fetch("srv/enc/a.bin"); err == nil {
		t.Fatal("the object was read although its KMS key is suspended")
	}
	if out, err := run("cp", src, "srv/enc/c.bin"); err == nil {
		t.Fatalf("an object was written although the KMS key is suspended:\n%s", out)
	}
	same("srv/team/b.bin")
	m.SetState(keyA, sakuramock.Active)
	same("srv/enc/a.bin")

	// After a restart the objects are read through the KMS again, with the
	// intermediate keys the server kept.
	stopServer()
	before := m.Count("decrypt")
	startServer()
	same("srv/enc/a.bin")
	same("srv/team/b.bin")
	must("cp", src, "srv/enc/after-restart.bin")
	must("cp", src, "srv/team/after-restart.bin")
	same("srv/enc/after-restart.bin")
	if m.Count("decrypt") == before {
		t.Fatal("reads after a restart did not ask the KMS")
	}
	if n := m.Count("encrypt") - wrappedBefore; n != 2 {
		t.Fatalf("%d intermediate keys were wrapped over two runs, want 2", n)
	}
	if !strings.Contains(log.String(), "the check at start passed") {
		t.Errorf("the plugin's check at start is not in the server log:\n%s", log.String())
	}
	for _, secret := range []string{"PRIVATE KEY", "Bearer ", "eyJ"} {
		if strings.Contains(log.String(), secret) {
			t.Errorf("the server log holds %q", secret)
		}
	}
}

// sealedPrefix is how a sealed key of a KMS key starts in an object's
// metadata, where the bytes are stored as base64.
func sealedPrefix(resourceID string) []byte {
	p := []byte(sealPrefix + resourceID + ":")
	return []byte(base64.StdEncoding.EncodeToString(p[:len(p)/3*3]))
}

type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}
