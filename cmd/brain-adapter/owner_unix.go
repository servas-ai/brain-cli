//go:build unix

package main

import (
	"os"
	"syscall"
)

// ownedByProcessUser: credential files must belong to the user running the adapter.
func ownedByProcessUser(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Geteuid()
}
