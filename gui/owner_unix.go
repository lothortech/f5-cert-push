//go:build !windows

package main

import (
	"fmt"
	"os"
	"path/filepath"
	"syscall"
)

// handOver gives a known_hosts file that was made while running as root (sudo) to the service account, so
// the tool, which runs as that account, can read it. It is deliberately narrow, because root is changing
// ownership of a path that came from a configuration file:
//   - never a folder, only the file itself;
//   - never through a symbolic link;
//   - only when the file's folder already belongs to the service account (the owner of the data folder), so
//     it can never touch /root, /etc or any other folder that is not the account's own.
//
// When it does not hand the file over it says so, and what to run instead.
func handOver(path string) {
	if os.Geteuid() != 0 {
		return
	}
	data := os.Getenv("F5GUI_DATA")
	if data == "" {
		data = "/var/lib/f5-cert-push-gui"
	}
	dfi, err := os.Stat(data)
	if err != nil {
		return
	}
	dst, ok := dfi.Sys().(*syscall.Stat_t)
	if !ok || dst.Uid == 0 {
		return // the data folder is root's: the service is root, nothing to hand over
	}
	fail := func(why string) {
		fmt.Fprintf(os.Stderr, "   note: %s is owned by root and %s; the service account may not be able to read it. Fix it with: chown <service account> %s\n", path, why, path)
	}
	fi, err := os.Lstat(path)
	if err != nil || !fi.Mode().IsRegular() {
		fail("is not a plain file")
		return
	}
	pfi, err := os.Lstat(filepath.Dir(path))
	if err != nil || !pfi.IsDir() {
		fail("its folder is not a plain folder")
		return
	}
	if pst, ok := pfi.Sys().(*syscall.Stat_t); !ok || pst.Uid != dst.Uid {
		fail("is not in the service account's own folder")
		return
	}
	os.Lchown(path, int(dst.Uid), int(dst.Gid))
}
