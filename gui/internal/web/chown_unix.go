//go:build !windows

package web

import (
	"os"
	"syscall"
)

// canWriteDir asks the system whether this process may create files in p (rights, and a read-only mount).
func canWriteDir(p string) bool { return syscall.Access(p, 2|1) == nil }

// sameOwner gives f the owner and group of like, when the process is allowed to (it is not an error if not).
func sameOwner(f *os.File, like os.FileInfo) {
	if st, ok := like.Sys().(*syscall.Stat_t); ok {
		f.Chown(int(st.Uid), int(st.Gid))
	}
}
