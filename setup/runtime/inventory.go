// SPDX-License-Identifier: Apache-2.0

package runtime

import (
	"context"
	"fmt"
	"net"
	"os"
	"time"

	"github.com/ndx-au/ndx-ip/broker"
	"github.com/ndx-au/ndx-ip/ingress/phc"
)

const inventoryBody = `{"service":"inventory","example":true,"items":[]}`

var inventoryRoute = phc.Service{Name: "inventory", Action: "read", Consequence: 1, Protocol: 6, Port: 443}

// Inventory serves a single read-only example over a private, UID-checked
// socket. It requires neither network credentials nor the provisioning profile.
func Inventory(ctx context.Context, socket string) error {
	if err := sandboxInventory(socket); err != nil {
		return err
	}
	return inventoryServer(ctx, socket)
}

func inventoryServer(ctx context.Context, socket string) error {
	ln, err := broker.ListenUnix(socket, os.Geteuid())
	if err != nil {
		return fmt.Errorf("open inventory socket: %w", err)
	}
	defer ln.Close()
	stop := context.AfterFunc(ctx, func() { ln.Close() })
	defer stop()
	for {
		conn, err := ln.Accept()
		if ctx.Err() != nil {
			if conn != nil {
				conn.Close()
			}
			return nil
		}
		if err != nil {
			return err
		}
		// Serialize the trivial local response and bound incomplete frames.
		serveInventory(conn)
	}
}

func serveInventory(c net.Conn) {
	defer c.Close()
	if c.SetDeadline(time.Now().Add(2*time.Second)) != nil {
		return
	}
	m, _, err := phc.ReadRequest(c)
	if err != nil || m.Service != inventoryRoute || m.Peer.ExpiresAt <= uint64(time.Now().Unix()) {
		return
	}
	if m.Request.Path != "/inventory" {
		_ = phc.WriteResponse(c, phc.ResponseMeta{Status: 404, Headers: phc.Headers{}}, nil)
		return
	}
	_ = phc.WriteResponse(c, phc.ResponseMeta{Status: 200, Headers: phc.Headers{"content-type": {"application/json"}}}, []byte(inventoryBody))
}
