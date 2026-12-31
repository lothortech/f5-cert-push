//go:build !windows

package sshkey

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/lothortech/f5-cert-push/gui/internal/sshtest"
)

func TestGenerateAndList(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "keys")
	for _, typ := range []string{"ed25519", "ecdsa"} {
		k, err := Generate(dir, "k-"+typ, typ, "f5-cert-push@my host!")
		if err != nil {
			t.Fatal(err)
		}
		if !strings.HasPrefix(k.Fingerprint, "SHA256:") || strings.ContainsAny(k.Comment, " !") || !strings.HasSuffix(k.Line, " "+k.Comment) {
			t.Errorf("%s: %+v", typ, k)
		}
		if fi, _ := os.Stat(k.Path); fi.Mode().Perm() != 0o600 {
			t.Errorf("private key mode %v", fi.Mode().Perm())
		}
		if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
			t.Errorf("folder mode %v", fi.Mode().Perm())
		}
	}
	before, _ := os.ReadFile(filepath.Join(dir, "k-ed25519"))
	if _, err := Generate(dir, "k-ed25519", "ed25519", "x"); err == nil {
		t.Error("overwrote a key")
	}
	if after, _ := os.ReadFile(filepath.Join(dir, "k-ed25519")); string(after) != string(before) {
		t.Error("the existing key changed")
	}
	for _, n := range []string{"", "../x", "A", "a b", "-x", strings.Repeat("a", 40)} {
		if _, err := Generate(dir, n, "ed25519", "c"); err == nil {
			t.Errorf("accepted name %q", n)
		}
	}
	if _, err := Generate(dir, "x", "rsa", "c"); err == nil {
		t.Error("accepted rsa")
	}
	if l := List(dir); len(l) != 2 || l[0].Name != "k-ecdsa" {
		t.Errorf("list: %v", l)
	}
	os.WriteFile(filepath.Join(dir, "lonely.pub"), []byte("junk"), 0o644)
	if l := List(dir); len(l) != 2 {
		t.Errorf("a lone .pub was listed: %d", len(l))
	}
}

func TestInstallLineRefusesInjection(t *testing.T) {
	k, _ := Generate(t.TempDir(), "k", "ed25519", "c")
	for _, bad := range []string{"", "ssh-ed25519 AAAA", k.Line + "'; rm -rf / #", "junk\n" + k.Line} {
		if s, err := InstallLine(bad); err == nil && strings.Contains(s, "rm -rf") {
			t.Errorf("accepted %q", bad)
		}
	}
	// a hostile comment is cleaned, not quoted around
	pub := strings.Fields(k.Line)
	s, err := InstallLine(pub[0] + " " + pub[1] + " x'; echo pwned; '")
	if err != nil || strings.Contains(s, "echo pwned") {
		t.Errorf("comment not cleaned: %v %q", err, s)
	}
}

func setupServer(t *testing.T, password string) (*sshtest.Server, Target, *Key) {
	s := sshtest.Start(t, password)
	dir := t.TempDir()
	k, err := Generate(filepath.Join(dir, "keys"), "k", "ed25519", "f5-cert-push@test")
	if err != nil {
		t.Fatal(err)
	}
	return s, Target{Host: s.Host, Port: s.Port, KnownHosts: filepath.Join(dir, "ssh", "known_hosts")}, k
}

func TestHostKeyScanKnownAndPin(t *testing.T) {
	s, tg, _ := setupServer(t, "pw")
	key, err := ScanHostKey(context.Background(), tg.Host, tg.Port, "", 5*time.Second)
	if err != nil || string(key.Marshal()) != string(s.HostKey.Marshal()) {
		t.Fatalf("scan: %v", err)
	}
	if st, _ := Known(tg.KnownHosts, tg.Host, tg.Port, key); st != "unknown" {
		t.Errorf("before pinning: %s", st)
	}
	if err := Pin(tg.KnownHosts, tg.Host, tg.Port, key); err != nil {
		t.Fatal(err)
	}
	if st, _ := Known(tg.KnownHosts, tg.Host, tg.Port, key); st != "pinned" {
		t.Errorf("after pinning: %s", st)
	}
	if fi, _ := os.Stat(tg.KnownHosts); fi.Mode().Perm() != 0o600 {
		t.Errorf("known_hosts mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Dir(tg.KnownHosts)); fi.Mode().Perm() != 0o700 {
		t.Errorf("folder mode %v", fi.Mode().Perm())
	}
	if err := Pin(tg.KnownHosts, tg.Host, tg.Port, key); err != nil { // pinning twice is fine
		t.Error(err)
	}
	if b, _ := os.ReadFile(tg.KnownHosts); strings.Count(string(b), "\n") != 1 {
		t.Errorf("duplicate lines: %q", b)
	}
	// another key for the same host is never pinned over the first
	other := sshtest.Start(t, "pw")
	if err := Pin(tg.KnownHosts, tg.Host, tg.Port, other.HostKey); err == nil {
		t.Error("replaced a pinned key")
	}
	if st, _ := Known(tg.KnownHosts, tg.Host, tg.Port, other.HostKey); st != "changed" {
		t.Errorf("a different key: %s", st)
	}
	if _, err := ScanHostKey(context.Background(), "127.0.0.1", 1, "", time.Second); err == nil {
		t.Error("scanned a closed port")
	}
}

func TestAuthorizeThenLogin(t *testing.T) {
	s, tg, k := setupServer(t, "s3cret pass")
	ctx := context.Background()
	key, _ := ScanHostKey(ctx, tg.Host, tg.Port, "", 5*time.Second)

	// not pinned: no login is even tried
	if _, err := Authorize(ctx, tg, Auth{Password: "s3cret pass"}, k.Line); err == nil || !strings.Contains(err.Error(), "not pinned") {
		t.Errorf("unpinned: %v", err)
	}
	if len(s.Logins) != 0 {
		t.Error("logged in to an unpinned host")
	}
	Pin(tg.KnownHosts, tg.Host, tg.Port, key)

	if _, err := Authorize(ctx, tg, Auth{Password: "wrong"}, k.Line); err != ErrNoPasswordLogin {
		t.Errorf("wrong password: %v", err)
	}
	if r := TestLogin(ctx, tg, k.Path); r.Login || !strings.Contains(r.Error, "does not accept") {
		t.Errorf("login before authorizing: %+v", r)
	}
	got, err := Authorize(ctx, tg, Auth{Password: "s3cret pass"}, k.Line)
	if err != nil || got != "added" {
		t.Fatalf("authorize: %q %v", got, err)
	}
	if got, _ := Authorize(ctx, tg, Auth{Password: "s3cret pass"}, k.Line); got != "already" {
		t.Errorf("second time: %q", got)
	}
	ak, _ := os.ReadFile(filepath.Join(s.Home, ".ssh", "authorized_keys"))
	if strings.Count(string(ak), k.Line) != 1 {
		t.Errorf("authorized_keys: %q", ak)
	}
	if fi, _ := os.Stat(filepath.Join(s.Home, ".ssh")); fi.Mode().Perm() != 0o700 {
		t.Errorf(".ssh mode %v", fi.Mode().Perm())
	}
	if fi, _ := os.Stat(filepath.Join(s.Home, ".ssh", "authorized_keys")); fi.Mode().Perm() != 0o600 {
		t.Errorf("authorized_keys mode %v", fi.Mode().Perm())
	}
	r := TestLogin(ctx, tg, k.Path)
	if !r.Login || r.HostKey != "pinned" || r.Version != "17.1.3.4" || r.ClientAddr != "127.0.0.1" || len(r.Notes) != 0 {
		t.Errorf("login report: %+v", r)
	}
	if r.Device != "" || r.Peers != nil {
		t.Errorf("no HA information was given: %+v", r)
	}
	// one unit of a pair: only the sync-failover group counts
	os.WriteFile(filepath.Join(s.Home, "cm"), []byte(`case "$*" in
  *"device one-line"*) echo 'cm device a.lab { hostname a.lab management-ip 192.0.2.11 self-device true unicast-address { { effective-ip management-ip effective-port cap ip management-ip } } version 17.1.3 }'
    echo 'cm device b.lab { hostname b.lab management-ip 192.0.2.12 self-device false unicast-address { { effective-ip management-ip effective-port cap ip management-ip } } version 17.1.3 }'
    echo 'cm device c.lab { hostname c.lab management-ip 192.0.2.13 self-device false version 17.1.3 }' ;;
  *"device-group one-line"*) echo 'cm device-group fo { x }'; echo 'cm device-group trust { x }' ;;
  *"device-group fo "*) printf 'cm device-group fo {\n    devices {\n        a.lab { }\n        b.lab {\n            set-sync-leader\n        }\n    }\n    type sync-failover\n}\n' ;;
  *"device-group trust "*) printf 'cm device-group trust {\n    devices {\n        a.lab { }\n        c.lab { }\n    }\n    type sync-only\n}\n' ;;
esac
`), 0o600)
	if r := TestLogin(ctx, tg, k.Path); r.Device != "a.lab" || len(r.Peers) != 1 || r.Peers[0] != (Peer{Name: "b.lab", Addr: "192.0.2.12"}) {
		t.Errorf("the pair: %+v", r)
	}
	// the allow list does not name us
	s.Allow = "{ 10.9.9.9 }"
	if r := TestLogin(ctx, tg, k.Path); len(r.Notes) != 1 || !strings.Contains(r.Notes[0], "allow list") {
		t.Errorf("allow note: %+v", r)
	}
	// an existing key without a final newline is not glued to ours
	os.WriteFile(filepath.Join(s.Home, ".ssh", "authorized_keys"), []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIDQ4 old@x"), 0o600)
	if got, err := Authorize(ctx, tg, Auth{Password: "s3cret pass"}, k.Line); err != nil || got != "added" {
		t.Fatalf("append: %q %v", got, err)
	}
	ak, _ = os.ReadFile(filepath.Join(s.Home, ".ssh", "authorized_keys"))
	if !strings.Contains(string(ak), "old@x\nssh-ed25519") {
		t.Errorf("glued lines: %q", ak)
	}
}

func TestAuthorizeWithAnAdminKey(t *testing.T) {
	s, tg, k := setupServer(t, "")
	ctx := context.Background()
	key, _ := ScanHostKey(ctx, tg.Host, tg.Port, "", 5*time.Second)
	Pin(tg.KnownHosts, tg.Host, tg.Port, key)
	if _, err := Authorize(ctx, tg, Auth{Password: "x"}, k.Line); err != ErrNoPasswordLogin {
		t.Errorf("a server without passwords: %v", err)
	}
	admin, _ := Generate(filepath.Join(t.TempDir(), "k"), "admin", "ecdsa", "admin")
	os.MkdirAll(filepath.Join(s.Home, ".ssh"), 0o700)
	os.WriteFile(filepath.Join(s.Home, ".ssh", "authorized_keys"), []byte(admin.Line+"\n"), 0o600)
	if got, err := Authorize(ctx, tg, Auth{KeyPath: admin.Path}, k.Line); err != nil || got != "added" {
		t.Fatalf("with an admin key: %q %v", got, err)
	}
	if r := TestLogin(ctx, tg, k.Path); !r.Login {
		t.Errorf("new key: %+v", r)
	}
	if _, err := Authorize(ctx, tg, Auth{KeyPath: "/nonexistent"}, k.Line); err == nil {
		t.Error("missing admin key")
	}
}

func TestChangedHostKeyStopsEverything(t *testing.T) {
	s, tg, k := setupServer(t, "pw")
	ctx := context.Background()
	other := sshtest.Start(t, "pw")
	// pin the OTHER server's key under this server's address: as if the BIG-IP had been replaced
	if err := Pin(tg.KnownHosts, tg.Host, tg.Port, other.HostKey); err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(ctx, tg, Auth{Password: "pw"}, k.Line); err == nil || !strings.Contains(err.Error(), "CHANGED") {
		t.Errorf("authorize: %v", err)
	}
	if len(s.Logins) != 0 {
		t.Error("a password was sent to a server whose host key changed")
	}
	if r := TestLogin(ctx, tg, k.Path); r.Login || r.HostKey != "changed" {
		t.Errorf("test login: %+v", r)
	}
}

func TestNotBashAndBadKeyFile(t *testing.T) {
	s, tg, k := setupServer(t, "pw")
	ctx := context.Background()
	key, _ := ScanHostKey(ctx, tg.Host, tg.Port, "", 5*time.Second)
	Pin(tg.KnownHosts, tg.Host, tg.Port, key)
	Authorize(ctx, tg, Auth{Password: "pw"}, k.Line)
	s.Shell = "tmsh"
	if r := TestLogin(ctx, tg, k.Path); !r.Login || len(r.Notes) == 0 || !strings.Contains(r.Notes[0], "bash") {
		t.Errorf("appliance-mode style shell: %+v", r)
	}
	os.WriteFile(filepath.Join(filepath.Dir(tg.KnownHosts), "bad"), []byte("not a key"), 0o600)
	if r := TestLogin(ctx, tg, filepath.Join(filepath.Dir(tg.KnownHosts), "bad")); r.Login || r.Error == "" {
		t.Errorf("bad key file: %+v", r)
	}
	if r := TestLogin(ctx, tg, "/nonexistent"); r.Login || r.Error == "" {
		t.Errorf("missing key file: %+v", r)
	}
}

func TestPinRefusesALink(t *testing.T) {
	s, tg, _ := setupServer(t, "pw")
	key, _ := ScanHostKey(context.Background(), tg.Host, tg.Port, "", 5*time.Second)
	dir := filepath.Dir(tg.KnownHosts)
	os.MkdirAll(dir, 0o700)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep me\n"), 0o600)
	if err := os.Symlink(victim, tg.KnownHosts); err != nil {
		t.Skip("no symlinks here")
	}
	if err := Pin(tg.KnownHosts, tg.Host, tg.Port, key); err == nil {
		t.Error("pinned through a link")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me\n" {
		t.Errorf("the link target was written to: %q", b)
	}
	_ = s
}

func TestLoginErrorsDoNotLeakPaths(t *testing.T) {
	_, tg, _ := setupServer(t, "pw")
	r := TestLogin(context.Background(), tg, "/nonexistent/secret/dir/key")
	if strings.Contains(r.Error, "/nonexistent") || strings.Contains(r.Error, "no such file") {
		t.Errorf("raw OS error: %q", r.Error)
	}
}

func TestPinRefusesAHardLinkedFile(t *testing.T) {
	_, tg, _ := setupServer(t, "pw")
	key, _ := ScanHostKey(context.Background(), tg.Host, tg.Port, "", 5*time.Second)
	os.MkdirAll(filepath.Dir(tg.KnownHosts), 0o700)
	victim := filepath.Join(t.TempDir(), "victim")
	os.WriteFile(victim, []byte("keep me\n"), 0o600)
	if err := os.Link(victim, tg.KnownHosts); err != nil {
		t.Skip("no hard links here")
	}
	if err := Pin(tg.KnownHosts, tg.Host, tg.Port, key); err == nil {
		t.Error("wrote to a file with two names")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep me\n" {
		t.Errorf("victim changed: %q", b)
	}
}

// A login with HostKey set takes that key only, whatever known_hosts says by then.
func TestLoginIsBoundToTheConfirmedHostKey(t *testing.T) {
	good, other := sshtest.Start(t, "pw"), sshtest.Start(t, "pw")
	ctx := context.Background()
	k, err := Generate(t.TempDir(), "k", "ecdsa", "c")
	if err != nil {
		t.Fatal(err)
	}
	confirmed, err := ScanHostKey(ctx, good.Host, good.Port, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	theirs, err := ScanHostKey(ctx, other.Host, other.Port, "", 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	kh := filepath.Join(t.TempDir(), "kh")
	if err := Pin(kh, other.Host, other.Port, theirs); err != nil {
		t.Fatal(err)
	}
	if _, err := Authorize(ctx, Target{Host: other.Host, Port: other.Port, KnownHosts: kh, HostKey: confirmed}, Auth{Password: "pw"}, k.Line); err == nil || len(other.Logins) != 0 {
		t.Errorf("logged in to another host key: %v %v", err, other.Logins)
	}
	if _, err := Authorize(ctx, Target{Host: good.Host, Port: good.Port, KnownHosts: "/nonexistent", HostKey: confirmed}, Auth{Password: "pw"}, k.Line); len(good.Logins) == 0 {
		t.Errorf("the confirmed host was refused: %v", err)
	}
}

// A BIG-IP has several host keys. Whichever one is pinned, it is the one asked for; a changed one is noticed.
func TestPinnedKeyTypeIsAskedFor(t *testing.T) {
	s := sshtest.StartTwoKeys(t, "pw")
	ctx := context.Background()
	ed, ec := s.HostKey, s.ECDSAKey
	k, err := Generate(filepath.Join(t.TempDir(), "keys"), "k", "ed25519", "f5-cert-push@test")
	if err != nil {
		t.Fatal(err)
	}
	tg := Target{Host: s.Host, Port: s.Port}
	if _, err := Authorize(ctx, Target{Host: tg.Host, Port: tg.Port, HostKey: ed}, Auth{Password: "pw"}, k.Line); err != nil {
		t.Fatal(err)
	}
	pin := func(pub ssh.PublicKey) {
		tg.KnownHosts = filepath.Join(t.TempDir(), "known_hosts")
		if err := Pin(tg.KnownHosts, tg.Host, tg.Port, pub); err != nil {
			t.Fatal(err)
		}
	}
	for name, pub := range map[string]ssh.PublicKey{"ed25519": ed, "ecdsa": ec} {
		pin(pub)
		got, err := ScanHostKey(ctx, tg.Host, tg.Port, tg.KnownHosts, 5*time.Second)
		if err != nil || Fingerprint(got) != Fingerprint(pub) {
			t.Errorf("%s is pinned, but the scan shows %v %v", name, got, err)
		}
		if r := TestLogin(ctx, tg, k.Path); !r.Login || r.HostKey != "pinned" {
			t.Errorf("%s is pinned: %+v", name, r)
		}
	}
	// another key of a type that the host has, and one of a type that it does not have
	other := sshtest.Start(t, "")
	rsaKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	rsaPub, _ := ssh.NewPublicKey(&rsaKey.PublicKey)
	for name, pub := range map[string]ssh.PublicKey{"ed25519": other.HostKey, "rsa": rsaPub} {
		pin(pub)
		if r := TestLogin(ctx, tg, k.Path); r.Login || r.HostKey != "changed" {
			t.Errorf("a wrong %s key: %+v", name, r)
		}
		got, err := ScanHostKey(ctx, tg.Host, tg.Port, tg.KnownHosts, 5*time.Second)
		if err != nil {
			t.Fatal(err)
		}
		if st, _ := Known(tg.KnownHosts, tg.Host, tg.Port, got); st != "changed" {
			t.Errorf("a wrong %s key: the scan says %s", name, st)
		}
	}
}
