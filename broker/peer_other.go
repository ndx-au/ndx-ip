// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !openbsd && !freebsd

package broker

import (
	"net"
	"os"
)

// Only same-user operation with filesystem access control is supported here.
func allowed(_ *net.UnixConn, uid int) bool { return uid == os.Geteuid() }
