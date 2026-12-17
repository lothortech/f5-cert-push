//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// dataDir is the data folder given with --data, else $F5GUI_DATA, else the default.
func dataDir(flagValue string) string {
	switch {
	case flagValue != "":
		return flagValue
	case os.Getenv("F5GUI_DATA") != "":
		return os.Getenv("F5GUI_DATA")
	}
	return "/var/lib/f5-cert-push-gui"
}

// serviceOwner is the uid and gid of the service account: the owner of the data folder. err is set when the
// folder cannot be examined, and the callers then refuse (they never assume the service is root).
func serviceOwner(data string) (uid, gid int, err error) {
	fi, err := os.Stat(data)
	if err != nil {
		return 0, 0, fmt.Errorf("the data folder %s cannot be examined (%v): give --data", data, err)
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, 0, fmt.Errorf("the data folder %s has no owner information", data)
	}
	return int(st.Uid), int(st.Gid), nil
}

// openFolder opens a folder without following a link and says who owns it.
func openFolder(p string) (*os.File, int, bool) {
	fd, err := syscall.Open(p, syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, 0, false
	}
	f := os.NewFile(uintptr(fd), p)
	fi, err := f.Stat()
	if err != nil {
		f.Close()
		return nil, 0, false
	}
	st, ok := fi.Sys().(*syscall.Stat_t)
	if !ok {
		f.Close()
		return nil, 0, false
	}
	return f, int(st.Uid), true
}

// knownHostsAllowedAsRoot decides whether root may write a known_hosts file at a path that came from the
// configuration, which administrators other than root can edit. Only a file in the service account's own
// folder is accepted (never a link, never anywhere else); anything else needs --known-hosts on the command
// line, typed by the person at the console. It fails closed: if the data folder cannot be examined, the
// answer is no. Outside root there is nothing to decide.
func knownHostsAllowedAsRoot(path, data string) error {
	if os.Geteuid() != 0 {
		return nil
	}
	uid, _, err := serviceOwner(data)
	if err != nil {
		return err
	}
	if uid == 0 {
		return nil // positively found, and it is root's: the service runs as root and its files are root's
	}
	dir, owner, okDir := openFolder(filepath.Dir(path))
	if !okDir || owner != uid {
		return fmt.Errorf("the known_hosts file %s comes from the configuration and is not in the service account's own folder: give --known-hosts explicitly if you really mean it", path)
	}
	dir.Close()
	if fi, err := os.Lstat(path); err == nil && !fi.Mode().IsRegular() {
		return fmt.Errorf("%s is not a plain file", path)
	}
	return nil
}

// handOver gives a known_hosts file that was made while running as root (sudo) to the service account, so
// the tool, which runs as that account, can read it. It is narrow because root is changing ownership of a
// path that came from a configuration file: it works on the open file, not the name (so a swapped path or a
// link cannot redirect it), only a plain file with one name, only in a folder the service account already
// owns, and it never touches a folder.
func handOver(path, data string) {
	if os.Geteuid() != 0 {
		return
	}
	uid, gid, err := serviceOwner(data)
	if err != nil || uid == 0 {
		return
	}
	fail := func(why string) {
		fmt.Fprintf(os.Stderr, "   note: %s stays owned by root (%s); the service account may not be able to read it. Fix it with: chown <service account> %s\n", path, why, path)
	}
	dir, owner, okDir := openFolder(filepath.Dir(path))
	if !okDir || owner != uid {
		fail("its folder is not the service account's own")
		return
	}
	defer dir.Close()
	fd, err := syscall.Openat(int(dir.Fd()), filepath.Base(path), syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		fail("it cannot be opened without following a link")
		return
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		fail("it is not a plain file")
		return
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); !ok || st.Nlink != 1 {
		fail("it has more than one name")
		return
	}
	f.Chown(uid, gid)
}
