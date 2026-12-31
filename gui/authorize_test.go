//go:build !windows

package main

import (
	"bufio"
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/lothortech/f5-cert-push/gui/internal/sshkey"
	"github.com/lothortech/f5-cert-push/gui/internal/sshtest"
)

func withStdin(s string) func() {
	old := stdin
	stdin = bufio.NewReader(strings.NewReader(s))
	return func() { stdin = old }
}

func newKey(t *testing.T) (string, *sshkey.Key) {
	data := t.TempDir()
	k, err := sshkey.Generate(filepath.Join(data, "keys"), "main", "ed25519", "f5-cert-push@test")
	if err != nil {
		t.Fatal(err)
	}
	return data, k
}

func fpOf(t *testing.T, s *sshtest.Server) string {
	key, err := sshkey.ScanHostKey(context.Background(), s.Host, s.Port, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	return sshkey.Fingerprint(key)
}

func TestAuthorizeKeyCommand(t *testing.T) {
	s := sshtest.Start(t, "console pw")
	data, k := newKey(t)
	kh := filepath.Join(t.TempDir(), "kh")
	port := itoa(s.Port)
	base := []string{"--data", data, "--host", s.Host, "--port", port, "--known-hosts", kh, "--password-stdin"}

	// a wrong fingerprint: nothing is pinned, nothing is sent
	defer withStdin("console pw\n")()
	if err := cmdAuthorize(append(base, "--fingerprint", "SHA256:nope")); err == nil {
		t.Error("accepted a wrong fingerprint")
	}
	if _, err := os.Stat(kh); err == nil || len(s.Logins) != 0 {
		t.Error("pinned or logged in after a wrong fingerprint")
	}

	// the right one
	defer withStdin("console pw\n")()
	if err := cmdAuthorize(append(base, "--fingerprint", "256 "+fpOf(t, s)+" root@bigip (ED25519)")); err != nil {
		t.Fatal(err)
	}
	ak, _ := os.ReadFile(filepath.Join(s.Home, ".ssh", "authorized_keys"))
	if !strings.Contains(string(ak), k.Line) {
		t.Errorf("authorized_keys: %q", ak)
	}
	if len(s.Logins) < 2 || s.Logins[0] != "password" || s.Logins[1] != "key" {
		t.Errorf("logins: %v", s.Logins)
	}

	// again: already pinned, key already there, no fingerprint needed
	defer withStdin("console pw\n")()
	if err := cmdAuthorize(append(base, "--fingerprint", "SHA256:nope")); err == nil {
		t.Error("a fingerprint that does not match was ignored because the key is pinned")
	}
	defer withStdin("console pw\n")()
	if err := cmdAuthorize(base); err != nil {
		t.Errorf("second run: %v", err)
	}
	// a wrong password
	defer withStdin("bad\n")()
	if err := cmdAuthorize(base); err == nil {
		t.Error("a wrong password was accepted")
	}
}

func TestAuthorizeKeyRefusals(t *testing.T) {
	data, _ := newKey(t)
	for name, args := range map[string][]string{
		"nothing":     {"--data", data},
		"both":        {"--data", data, "--f5", "a", "--host", "h"},
		"unknown f5":  {"--data", data, "--f5", "zzz", "--config", filepath.Join(data, "none.conf")},
		"no key":      {"--data", t.TempDir(), "--host", "127.0.0.1", "--password-stdin", "--known-hosts", filepath.Join(data, "kh")},
		"no terminal": {"--data", data, "--host", "127.0.0.1", "--known-hosts", filepath.Join(data, "kh")},
		"unreachable": {"--data", data, "--host", "127.0.0.1", "--port", "1", "--known-hosts", filepath.Join(data, "kh"), "--password-stdin"},
	} {
		defer withStdin("pw\n")()
		if err := cmdAuthorize(args); err == nil {
			t.Errorf("%s: no error", name)
		}
	}
	// two keys and no --key
	k2 := filepath.Join(data, "keys")
	sshkey.Generate(k2, "second", "ecdsa", "c")
	defer withStdin("pw\n")()
	if err := cmdAuthorize([]string{"--data", data, "--host", "127.0.0.1", "--password-stdin"}); err == nil || !strings.Contains(err.Error(), "more than one key") {
		t.Errorf("two keys: %v", err)
	}
}

func TestAuthorizeFromConfigWithAPeerAndAdminKey(t *testing.T) {
	a, b := sshtest.Start(t, ""), sshtest.Start(t, "")
	data, k := newKey(t)
	admin, _ := sshkey.Generate(filepath.Join(t.TempDir(), "k"), "admin", "ecdsa", "admin")
	for _, s := range []*sshtest.Server{a, b} {
		os.MkdirAll(filepath.Join(s.Home, ".ssh"), 0o700)
		os.WriteFile(filepath.Join(s.Home, ".ssh", "authorized_keys"), []byte(admin.Line+"\n"), 0o600)
	}
	kh := filepath.Join(t.TempDir(), "kh")
	cfg := filepath.Join(t.TempDir(), "c.conf")
	os.WriteFile(cfg, []byte("[defaults]\nknown_hosts_file = "+kh+"\n[f5:one]\nhost = "+a.Host+"\nport = "+itoa(a.Port)+"\n"), 0o600)
	// via the configuration; the fingerprint flag matches only one of two hosts, so the pair is by --host/--peer
	defer withStdin("")()
	if err := cmdAuthorize([]string{"--data", data, "--f5", "one", "--config", cfg, "--admin-key", admin.Path, "--fingerprint", fpOf(t, a)}); err != nil {
		t.Fatal(err)
	}
	ak, _ := os.ReadFile(filepath.Join(a.Home, ".ssh", "authorized_keys"))
	if !strings.Contains(string(ak), k.Line) {
		t.Error("the unit named in the configuration was not authorized")
	}
	if b0, _ := os.ReadFile(filepath.Join(b.Home, ".ssh", "authorized_keys")); strings.Contains(string(b0), k.Line) {
		t.Error("the other unit was touched")
	}
}
