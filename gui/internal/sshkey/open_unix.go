//go:build !windows

package sshkey

import (
	"errors"
	"os"
	"syscall"
)

// openAppend opens (or creates) file for appending without following a link, and checks the open file: a
// plain file with a single name. Checking the descriptor, not the name, leaves no gap to swap a link into.
func openAppend(file string) (*os.File, error) {
	fd, err := syscall.Open(file, syscall.O_WRONLY|syscall.O_APPEND|syscall.O_CREAT|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0o600)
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
