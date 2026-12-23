// SPDX-License-Identifier: Apache-2.0

package peercred

import (
	"net"
	"syscall"
)

func Matches(c *net.UnixConn, uid int) bool {
	raw, err := c.SyscallConn()
	if err != nil {
		return false
	}
	ok := false
	err = raw.Control(func(fd uintptr) {
		cred, e := syscall.GetsockoptUcred(int(fd), syscall.SOL_SOCKET, syscall.SO_PEERCRED)
		ok = e == nil && int(cred.Uid) == uid
	})
	return err == nil && ok
}
