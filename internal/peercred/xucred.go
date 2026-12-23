// SPDX-License-Identifier: Apache-2.0

//go:build freebsd || darwin

package peercred

import (
	"net"
	"runtime"
	"syscall"
	"unsafe"
)

// FreeBSD struct xucred. The final union is pointer-aligned and holds
// either cr_pid or an unused pointer. The full structure is 88 bytes on LP64.
type xucred struct {
	Version uint32
	UID     uint32
	Ngroups int16
	Groups  [16]uint32
	_       uintptr
}

func Matches(c *net.UnixConn, uid int) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		const solLocal, localPeercred = 0, 1
		var cred xucred
		size := uint32(unsafe.Sizeof(cred))
		if runtime.GOOS == "darwin" {
			// Darwin ends at the groups array, without FreeBSD's final union.
			size = uint32(unsafe.Offsetof(cred.Groups) + unsafe.Sizeof(cred.Groups))
		}
		n := size
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeercred,
			uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&n)), 0)
		ok = errno == 0 && n == size && cred.Version == 0 && int(cred.UID) == uid
	})
	return err == nil && ok
}
