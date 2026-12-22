// SPDX-License-Identifier: Apache-2.0

//go:build freebsd

package broker

import (
	"net"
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

func allowed(c *net.UnixConn, uid int) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		const solLocal, localPeercred = 0, 1
		var cred xucred
		const size = uint32(unsafe.Sizeof(cred))
		n := size
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, solLocal, localPeercred,
			uintptr(unsafe.Pointer(&cred)), uintptr(unsafe.Pointer(&n)), 0)
		ok = errno == 0 && n == size && cred.Version == 0 && int(cred.UID) == uid
	})
	return err == nil && ok
}
