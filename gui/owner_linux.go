package main

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
)

// defaultKnownHosts is the known_hosts file the tool will really read. When root runs a command for the
// service (sudo), that is the service account's, not root's: the service runs with HOME set to its data folder.
func defaultKnownHosts(data string) (string, error) {
	if os.Geteuid() == 0 {
		uid, _, err := serviceOwner(data)
		if err != nil {
			return "", err
		}
		if uid != 0 {
			return filepath.Join(data, ".ssh", "known_hosts"), nil
		}
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "", errors.New("cannot find a home folder: give --known-hosts")
	}
	return filepath.Join(h, ".ssh", "known_hosts"), nil
}

// withServiceFiles runs f with the service account's rights on files, when this process is root and the data
// folder belongs to another account. The service account can change anything in its folder at any time, so root
// must not create or append there with its own rights: with these, a link or a swapped folder leads nowhere the
// account could not write by itself, and what is made belongs to it. f must not start goroutines.
func withServiceFiles(data string, f func() error) error {
	if os.Geteuid() != 0 {
		return f()
	}
	uid, gid, err := serviceOwner(data)
	if err != nil {
		return err
	}
	if uid == 0 {
		return f()
	}
	done := make(chan error, 1)
	go func() {
		// the file-system ids belong to the thread; it is never unlocked, so the runtime ends it with the goroutine
		runtime.LockOSThread()
		if _, _, e := syscall.RawSyscall(syscall.SYS_SETGROUPS, 0, 0, 0); e != 0 { // this thread only
			done <- errors.New("cannot drop root's groups: nothing was written")
			return
		}
		syscall.Setfsgid(gid)
		syscall.Setfsuid(uid)
		// these calls report nothing: asking again (with an id that cannot be set) returns the current one
		g, _, _ := syscall.RawSyscall(syscall.SYS_SETFSGID, ^uintptr(0), 0, 0)
		u, _, _ := syscall.RawSyscall(syscall.SYS_SETFSUID, ^uintptr(0), 0, 0)
		if int(g) != gid || int(u) != uid {
			done <- errors.New("cannot switch to the service account's rights: nothing was written")
			return
		}
		done <- f()
	}()
	return <-done
}
