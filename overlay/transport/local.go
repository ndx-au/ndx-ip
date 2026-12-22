// SPDX-License-Identifier: Apache-2.0

package transport

import (
	"encoding/binary"
	"io"
	"net"
	"net/netip"
	"os"
	"sync"

	"golang.zx2c4.com/wireguard/conn"
)

// LocalBind limits the proving demo to IPv4 loopback. A pair of inherited
// pipes can carry the same WireGuard datagrams for socket-free tests.
type LocalBind struct {
	mu             sync.Mutex
	udp            *net.UDPConn
	reader, writer *os.File
	open           bool
}

func PipeBind(reader, writer *os.File) *LocalBind { return &LocalBind{reader: reader, writer: writer} }

func (b *LocalBind) Endpoint() netip.AddrPort {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.udp != nil {
		return b.udp.LocalAddr().(*net.UDPAddr).AddrPort()
	}
	return netip.MustParseAddrPort("127.0.0.1:51820")
}

func (b *LocalBind) Open(port uint16) ([]conn.ReceiveFunc, uint16, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.open {
		return nil, 0, conn.ErrBindAlreadyOpen
	}
	var read func([]byte) (int, netip.AddrPort, error)
	if b.reader != nil {
		port = 51820
		read = func(p []byte) (int, netip.AddrPort, error) {
			var size [2]byte
			if _, err := io.ReadFull(b.reader, size[:]); err != nil {
				return 0, netip.AddrPort{}, net.ErrClosed
			}
			n := int(binary.BigEndian.Uint16(size[:]))
			if n > len(p) {
				return 0, netip.AddrPort{}, net.ErrClosed
			}
			_, err := io.ReadFull(b.reader, p[:n])
			return n, b.Endpoint(), err
		}
	} else {
		s, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(port)})
		if err != nil {
			return nil, 0, err
		}
		b.udp = s
		port = s.LocalAddr().(*net.UDPAddr).AddrPort().Port()
		read = s.ReadFromUDPAddrPort
	}
	b.open = true
	recv := func(p [][]byte, sizes []int, eps []conn.Endpoint) (int, error) {
		n, ep, err := read(p[0])
		if err != nil {
			return 0, err
		}
		if !ep.Addr().IsLoopback() {
			return 0, nil
		}
		sizes[0] = n
		eps[0] = &conn.StdNetEndpoint{AddrPort: ep}
		return 1, nil
	}
	return []conn.ReceiveFunc{recv}, port, nil
}

func (b *LocalBind) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	if !b.open {
		return nil
	}
	b.open = false
	if b.udp != nil {
		return b.udp.Close()
	}
	b.writer.Close()
	return b.reader.Close()
}

func (b *LocalBind) Send(bufs [][]byte, ep conn.Endpoint) error {
	b.mu.Lock()
	udp, open := b.udp, b.open
	b.mu.Unlock()
	if !open {
		return net.ErrClosed
	}
	dst, ok := ep.(*conn.StdNetEndpoint)
	if !ok || !dst.Addr().IsLoopback() {
		return net.InvalidAddrError("loopback required")
	}
	for _, p := range bufs {
		var err error
		if udp != nil {
			_, err = udp.WriteToUDPAddrPort(p, dst.AddrPort)
		} else {
			_, err = b.writer.Write(append(binary.BigEndian.AppendUint16(nil, uint16(len(p))), p...))
		}
		if err != nil {
			return err
		}
	}
	return nil
}
func (*LocalBind) BatchSize() int       { return 1 }
func (*LocalBind) SetMark(uint32) error { return nil }
func (*LocalBind) ParseEndpoint(s string) (conn.Endpoint, error) {
	ep, err := netip.ParseAddrPort(s)
	if err != nil || !ep.Addr().IsLoopback() {
		return nil, net.InvalidAddrError("loopback required")
	}
	return &conn.StdNetEndpoint{AddrPort: ep}, nil
}
