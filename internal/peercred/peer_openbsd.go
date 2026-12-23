// SPDX-License-Identifier: Apache-2.0

//go:build openbsd

package peercred

import (
	"encoding/binary"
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
		// Use the libc-backed wrapper for pinsyscalls. Multiaddr holds
		// the 12-byte native sockpeercred (uid, gid, pid).
		const soPeercred = 0x1022
		cred, e := syscall.GetsockoptIPv6Mreq(int(fd), syscall.SOL_SOCKET, soPeercred)
		if e != nil {
			return
		}
		peerUID := binary.NativeEndian.Uint32(cred.Multiaddr[:4])
		pid := int32(binary.NativeEndian.Uint32(cred.Multiaddr[8:12]))
		ok = pid > 0 && int(peerUID) == uid
	})
	return err == nil && ok
}
