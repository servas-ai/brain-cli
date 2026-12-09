// SPDX-License-Identifier: Apache-2.0
//go:build windows

package accessone

import (
	"os"
	"strings"
	"syscall"
	"unsafe"
)

var serviceAdvapi = syscall.NewLazyDLL("advapi32.dll")
var serviceGetSecurity = serviceAdvapi.NewProc("GetSecurityInfo")
var serviceStringifySecurity = serviceAdvapi.NewProc("ConvertSecurityDescriptorToStringSecurityDescriptorW")
var serviceLocalFree = syscall.NewLazyDLL("kernel32.dll").NewProc("LocalFree")

// Inspect the opened handle, not a path that may have changed. Windows file
// mode bits cannot establish privacy. Only the current owner, SYSTEM and local
// Administrators may have allow ACEs; NULL/empty/unrecognized DACLs fail closed.
func serviceKeyProtected(_ string, f *os.File, _ os.FileInfo) bool {
	token, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return false
	}
	defer token.Close()
	user, err := token.GetTokenUser()
	if err != nil {
		return false
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return false
	}
	var sd uintptr
	result, _, _ := serviceGetSecurity.Call(f.Fd(), 1, 5, 0, 0, 0, 0, uintptr(unsafe.Pointer(&sd)))
	if result != 0 || sd == 0 {
		return false
	}
	defer serviceLocalFree.Call(sd)
	var raw *uint16
	ok, _, _ := serviceStringifySecurity.Call(sd, 1, 5, uintptr(unsafe.Pointer(&raw)), 0)
	if ok == 0 || raw == nil {
		return false
	}
	defer serviceLocalFree.Call(uintptr(unsafe.Pointer(raw)))
	var chars []uint16
	for i := uintptr(0); i < 65536; i++ {
		c := *(*uint16)(unsafe.Pointer(uintptr(unsafe.Pointer(raw)) + 2*i))
		if c == 0 {
			return serviceKeyPrivateSDDL(syscall.UTF16ToString(chars), sid)
		}
		chars = append(chars, c)
	}
	return false
}

func serviceKeyPrivateSDDL(text, sid string) bool {
	owner := strings.SplitN(strings.TrimPrefix(text, "O:"), "D:", 2)
	if !strings.HasPrefix(text, "O:") || len(owner) != 2 || owner[0] != sid {
		return false
	}
	count := 0
	for _, entry := range strings.Split(owner[1], "(")[1:] {
		fields := strings.Split(strings.SplitN(entry, ")", 2)[0], ";")
		if len(fields) != 6 {
			return false
		}
		if fields[0] == "D" {
			continue
		}
		if fields[0] != "A" {
			return false
		}
		switch fields[5] {
		case sid, "SY", "BA", "S-1-5-18", "S-1-5-32-544":
			count++
		default:
			return false
		}
	}
	return count > 0
}
