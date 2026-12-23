// SPDX-License-Identifier: Apache-2.0

//go:build linux || freebsd || openbsd

package broker

import (
	"net"

	"github.com/ndx-au/ndx-ip/internal/peercred"
)

func allowed(c *net.UnixConn, uid int) bool { return peercred.Matches(c, uid) }
