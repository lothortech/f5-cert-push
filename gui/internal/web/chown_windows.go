//go:build windows

package web

import "os"

func sameOwner(f *os.File, like os.FileInfo) {}

func canWriteDir(string) bool { return true }
