//go:build windows

package sshkey

import (
	"errors"
	"os"
)

// openAppend refuses a link or any non-plain file (checked before and after opening), then appends.
func openAppend(file string) (*os.File, error) {
	if fi, err := os.Lstat(file); err == nil && !fi.Mode().IsRegular() {
		return nil, errors.New(file + " is not a plain file (a link or a device): not writing to it")
	}
	f, err := os.OpenFile(file, os.O_WRONLY|os.O_APPEND|os.O_CREATE, 0o600)
	if err != nil {
		return nil, err
	}
	if fi, err := f.Stat(); err != nil || !fi.Mode().IsRegular() {
		f.Close()
		return nil, errors.New(file + " is not a plain file: not writing to it")
	}
	return f, nil
}

func mayMakeFolder() bool { return true }
