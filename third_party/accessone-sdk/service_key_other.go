// SPDX-License-Identifier: Apache-2.0
//go:build !linux && !darwin && !freebsd && !openbsd && !netbsd && !dragonfly && !windows

package accessone

import "os"

// Provisioning on other platforms needs an explicit protected-keystore adapter.
// Unix mode bits cannot prove Windows ACL ownership; fail closed.
func serviceKeyProtected(string, *os.File, os.FileInfo) bool { return false }
