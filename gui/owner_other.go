//go:build !linux

package main

import (
	"errors"
	"os"
	"path/filepath"
)

// The installer and the service account are Linux only; elsewhere a command runs as the person who types it.
func defaultKnownHosts(string) (string, error) {
	h, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("cannot find a home folder: give --known-hosts")
	}
	return filepath.Join(h, ".ssh", "known_hosts"), nil
}

func withServiceFiles(_ string, f func() error) error { return f() }
