// SPDX-License-Identifier: Apache-2.0

//go:build !linux && !freebsd && !openbsd && !darwin

package peercred

import "net"

func Matches(*net.UnixConn, int) bool { return false }
