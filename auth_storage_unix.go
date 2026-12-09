//go:build !windows

package main

import (
	"os"
	"syscall"
)

func authPrivateMode(st os.FileInfo) bool                  { return st.Mode().Perm()&0077 == 0 }
func sealAuthData(_ string, data []byte) ([]byte, error)   { return data, nil }
func unsealAuthData(_ string, data []byte) ([]byte, error) { return data, nil }

// authOwnedByMe: SyncLogin token files must belong to the current user.
func authOwnedByMe(st os.FileInfo) bool {
	s, ok := st.Sys().(*syscall.Stat_t)
	return ok && int(s.Uid) == os.Getuid()
}
