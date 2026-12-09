//go:build !unix

package main

import "os"

// The adapter runs on Linux; elsewhere file ownership cannot be verified and
// the credential file is refused.
func ownedByProcessUser(os.FileInfo) bool { return false }
