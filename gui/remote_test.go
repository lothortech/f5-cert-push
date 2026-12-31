package main

import (
	"path/filepath"
	"testing"

	"github.com/lothortech/f5-cert-push/gui/internal/settings"
)

// A new address must not quietly drop the port or an administrator's own certificate.
func TestRemoteEnableKeepsWhatIsNotNamed(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "settings.json")
	run := func(ok bool, args ...string) settings.Settings {
		t.Helper()
		if err := cmdRemote(append([]string{"enable", "--data", dir}, args...)); (err == nil) != ok {
			t.Fatalf("%v: error %v, want success %v", args, err, ok)
		}
		s, err := settings.Load(path)
		if err != nil {
			t.Fatal(err)
		}
		return s
	}
	run(false, "--listen", "192.0.2.10")
	run(false, "--listen", "192.0.2.10", "--allow", "0.0.0.0/0")
	if s := run(true, "--listen", "192.0.2.10", "--allow", "198.51.100.7, 198.51.100.0/24"); s.Listen != "192.0.2.10:9446" || s.TLS != settings.TLSSelfSigned || len(s.Allow) != 2 {
		t.Errorf("first: %+v", s)
	}
	run(true, "--listen", "192.0.2.10", "--allow", "198.51.100.7", "--port", "9555", "--cert", "/c.pem", "--key", "/k.pem")
	if s := run(true, "--listen", "192.0.2.11", "--allow", "198.51.100.8"); s.Listen != "192.0.2.11:9555" || s.TLS != settings.TLSCustom || s.CertFile != "/c.pem" || s.KeyFile != "/k.pem" {
		t.Errorf("the port or the certificate was dropped: %+v", s)
	}
	if s := run(true, "--listen", "192.0.2.11", "--allow", "198.51.100.8", "--port", "9446", "--tls", "self-signed"); s.Listen != "192.0.2.11:9446" || s.TLS != settings.TLSSelfSigned || s.CertFile != "" {
		t.Errorf("what was named was not used: %+v", s)
	}
}
