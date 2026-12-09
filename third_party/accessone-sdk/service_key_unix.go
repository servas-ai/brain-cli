// SPDX-License-Identifier: Apache-2.0
//go:build linux || darwin || freebsd || openbsd || netbsd || dragonfly

package accessone

import (
	"os"
	"path/filepath"
	"syscall"
)

func serviceKeyOwned(info os.FileInfo) bool {
	s, ok := info.Sys().(*syscall.Stat_t)
	return ok && s.Uid == uint32(os.Geteuid())
}

// Secret mounts may use root-owned symlinks. Every path component, including
// both the symlink route and resolved target, must be root-owned and unwritable
// by other users. The opened inode is checked to prevent link-swap substitution.
func serviceKeyProtected(path string, f *os.File, info os.FileInfo) bool {
	before, err := os.Lstat(path)
	if err != nil {
		return false
	}
	if before.Mode().IsRegular() && serviceKeyOwned(info) && os.SameFile(before, info) && info.Mode().Perm() == 0600 && info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) == 0 {
		return true
	}
	stat, ok := info.Sys().(*syscall.Stat_t)
	if !ok || stat.Uid != 0 || info.Mode().Perm()&0137 != 0 || info.Mode().Perm()&0400 == 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0 {
		return false
	}
	resolved, err := filepath.EvalSymlinks(path)
	if err != nil {
		return false
	}
	for _, route := range []string{path, resolved} {
		absolute, err := filepath.Abs(route)
		if err != nil {
			return false
		}
		for current := absolute; ; current = filepath.Dir(current) {
			entry, err := os.Lstat(current)
			if err != nil {
				return false
			}
			st, ok := entry.Sys().(*syscall.Stat_t)
			if !ok || st.Uid != 0 || (entry.Mode()&os.ModeSymlink == 0 && entry.Mode().Perm()&0022 != 0) {
				return false
			}
			if current == filepath.Dir(current) {
				break
			}
		}
	}
	final, err := os.Stat(path)
	return err == nil && os.SameFile(final, info)
}
