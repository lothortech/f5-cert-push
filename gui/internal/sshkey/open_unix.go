//go:build !windows

package sshkey

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// openAppend opens (or creates) file for appending without following a link anywhere that matters: the
// folder is opened first (never through a link in its last part) and the file is opened relative to that
// folder handle, so swapping the folder's name afterwards changes nothing. The open file is then checked:
// a plain file with a single name.
func openAppend(file string) (*os.File, error) {
	dfd, err := syscall.Open(filepath.Dir(file), syscall.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, errors.New(filepath.Dir(file) + " cannot be opened as a plain folder: not writing to it")
	}
	defer syscall.Close(dfd)
	fd, err := syscall.Openat(dfd, filepath.Base(file), syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
	if err != nil {
		return nil, errors.New(file + " cannot be opened without following a link: not writing to it")
	}
	f := os.NewFile(uintptr(fd), file)
	fi, err := f.Stat()
	if err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New(file + " is not a plain file: not writing to it")
	}
	if st, ok := fi.Sys().(*syscall.Stat_t); ok && st.Nlink != 1 {
		f.Close()
		return nil, errors.New(file + " has more than one name: not writing to it")
	}
	return f, nil
}

// mayMakeFolder: root never creates folders on a path that came from a configuration file.
func mayMakeFolder() bool { return os.Geteuid() != 0 }
