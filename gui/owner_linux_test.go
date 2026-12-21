package main

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
)

func TestDefaultKnownHostsIsTheOneTheToolReads(t *testing.T) {
	data := t.TempDir()
	if os.Geteuid() != 0 {
		t.Setenv("HOME", "/home/me")
		if p, err := defaultKnownHosts(data); err != nil || p != "/home/me/.ssh/known_hosts" {
			t.Errorf("%q %v", p, err)
		}
		return
	}
	os.Chown(data, 65534, 65534)
	if p, err := defaultKnownHosts(data); err != nil || p != filepath.Join(data, ".ssh", "known_hosts") {
		t.Errorf("as root for a service account: %q %v", p, err)
	}
	if _, err := defaultKnownHosts(filepath.Join(data, "none")); err == nil {
		t.Error("a data folder that cannot be examined was accepted")
	}
}

// Root working for the service account has only that account's rights on files (needs root: run by e2e-install.sh).
func TestWithServiceFilesHasOnlyTheAccountsRights(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	base := t.TempDir()
	os.Chmod(filepath.Dir(base), 0o755)
	os.Chmod(base, 0o755)
	data, private := filepath.Join(base, "data"), filepath.Join(base, "private")
	os.Mkdir(data, 0o700)
	os.Mkdir(private, 0o700)
	os.Chown(data, 65534, 65534)
	os.Symlink(private, filepath.Join(data, "link"))
	err := withServiceFiles(data, func() error { return os.WriteFile(filepath.Join(data, "mine"), nil, 0o600) })
	fi, serr := os.Stat(filepath.Join(data, "mine"))
	if err != nil || serr != nil || fi.Sys().(*syscall.Stat_t).Uid != 65534 {
		t.Fatalf("own folder: %v %v", err, serr)
	}
	if err := withServiceFiles(data, func() error { return os.WriteFile(filepath.Join(data, "link", "x"), nil, 0o600) }); err == nil {
		t.Error("wrote into root's folder through a link")
	}
	if err := os.WriteFile(filepath.Join(private, "after"), nil, 0o600); err != nil {
		t.Errorf("this process lost its own rights: %v", err)
	}
}
