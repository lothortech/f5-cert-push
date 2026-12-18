package settings

import (
	"net/netip"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

func TestDefaultsAreLoopbackOnly(t *testing.T) {
	d := Default()
	if err := d.Validate(); err != nil || d.Remote() {
		t.Fatalf("%v remote=%v", err, d.Remote())
	}
	s, err := Load(filepath.Join(t.TempDir(), "none.json"))
	if err != nil || s.Listen != DefaultListen || s.IdleMinutes != 30 {
		t.Errorf("%+v %v", s, err)
	}
}

func TestRemoteNeedsASourceAndHTTPS(t *testing.T) {
	s := Default()
	s.Listen = "192.0.2.10:9446"
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "allowed source") {
		t.Errorf("no source: %v", err)
	}
	s.Allow = []string{"198.51.100.0/24"}
	if err := s.Validate(); err == nil || !strings.Contains(err.Error(), "HTTPS") {
		t.Errorf("no https: %v", err)
	}
	s.TLS = TLSSelfSigned
	if err := s.Validate(); err != nil {
		t.Errorf("valid: %v", err)
	}
	for _, bad := range []string{"0.0.0.0:9446", "[::]:9446", ":9446", "example.com:9446", "192.0.2.10", "192.0.2.10:0", "192.0.2.10:70000", "192.0.2.10:x"} {
		b := s
		b.Listen = bad
		if b.Validate() == nil {
			t.Errorf("accepted listen %q", bad)
		}
	}
	for _, bad := range [][]string{{"0.0.0.0/0"}, {"::/0"}, {"nonsense"}, {"10.0.0.0/33"}, {"198.51.100.0/24", "x"}} {
		b := s
		b.Allow = bad
		if b.Validate() == nil {
			t.Errorf("accepted allow %v", bad)
		}
	}
}

func TestOtherFields(t *testing.T) {
	s := Default()
	for name, f := range map[string]func(*Settings){
		"bad proxy":       func(s *Settings) { s.TrustedProxies = []string{"nope"} },
		"bad host":        func(s *Settings) { s.PublicHosts = []string{"a b"} },
		"bad host 2":      func(s *Settings) { s.PublicHosts = []string{"-x.example"} },
		"custom no paths": func(s *Settings) { s.TLS = TLSCustom },
		"custom relative": func(s *Settings) { s.TLS = TLSCustom; s.CertFile, s.KeyFile = "a", "b" },
		"unknown tls":     func(s *Settings) { s.TLS = "magic" },
		"idle short":      func(s *Settings) { s.IdleMinutes = 1 },
		"idle > max":      func(s *Settings) { s.IdleMinutes = 600; s.MaxHours = 2 },
		"max huge":        func(s *Settings) { s.MaxHours = 500 },
	} {
		b := s
		f(&b)
		if b.Validate() == nil {
			t.Errorf("%s accepted", name)
		}
	}
	ok := s
	ok.TrustedProxies = []string{"10.0.0.5", "10.1.0.0/16"}
	ok.PublicHosts = []string{"f5gui.example.net"}
	ok.TLS = TLSCustom
	ok.CertFile, ok.KeyFile = "/etc/ssl/c.pem", "/etc/ssl/k.pem"
	if err := ok.Validate(); err != nil {
		t.Error(err)
	}
}

func TestSaveLoadRoundTrip(t *testing.T) {
	path := filepath.Join(t.TempDir(), "settings.json")
	s := Default()
	s.Listen, s.Allow, s.TLS = "192.0.2.10:9446", []string{"198.51.100.7", "203.0.113.0/24"}, TLSSelfSigned
	if err := Save(path, s); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(path); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Errorf("mode %v", fi.Mode().Perm())
	}
	got, err := Load(path)
	if err != nil || got.Listen != s.Listen || len(got.Allow) != 2 || got.TLS != TLSSelfSigned {
		t.Errorf("%+v %v", got, err)
	}
	bad := s
	bad.Allow = nil
	if err := Save(path, bad); err == nil {
		t.Error("saved an invalid settings")
	}
	if again, _ := Load(path); len(again.Allow) != 2 {
		t.Error("a refused save changed the file")
	}
	os.WriteFile(path, []byte("{not json"), 0o600)
	if _, err := Load(path); err == nil {
		t.Error("loaded junk")
	}
}

func TestNets(t *testing.T) {
	n, err := ParseNets([]string{"198.51.100.0/24", " 203.0.113.9 ", "", "2001:db8::/32"})
	if err != nil || len(n) != 3 {
		t.Fatal(n, err)
	}
	for addr, want := range map[string]bool{"198.51.100.200": true, "198.51.101.1": false, "203.0.113.9": true, "203.0.113.10": false, "2001:db8::1": true, "::ffff:203.0.113.9": true} {
		if Contains(n, netip.MustParseAddr(addr)) != want {
			t.Errorf("%s: want %v", addr, want)
		}
	}
	if !IsLoopbackListen("127.0.0.1:1") || !IsLoopbackListen("[::1]:1") || !IsLoopbackListen("localhost:1") || IsLoopbackListen("192.0.2.1:1") || IsLoopbackListen("junk") {
		t.Error("IsLoopbackListen")
	}
}
