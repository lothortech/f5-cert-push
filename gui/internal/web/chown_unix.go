//go:build !windows

package web

import (
	"os"
	"syscall"
)

// sameOwner gives f the owner and group of like, when the process is allowed to (it is not an error if not).
func sameOwner(f *os.File, like os.FileInfo) {
	if st, ok := like.Sys().(*syscall.Stat_t); ok {
		f.Chown(int(st.Uid), int(st.Gid))
	}
}
