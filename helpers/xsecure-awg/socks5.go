// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"crypto/subtle"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"sync"
	"time"
)

const (
	socks5Version = 0x05

	authMethodNone     = 0x00
	authMethodUserPass = 0x02
	authMethodNoAccept = 0xFF

	userPassAuthVersion = 0x01
	authStatusOK        = 0x00
	authStatusFail      = 0x01

	cmdConnect      = 0x01
	cmdUDPAssociate = 0x03

	atypIPv4   = 0x01
	atypDomain = 0x03
	atypIPv6   = 0x04

	repSuccess             = 0x00
	repGeneralFailure      = 0x01
	repConnectionRefused   = 0x05
	repCommandNotSupported = 0x07
	repAddrNotSupported    = 0x08

	handshakeTimeout = 15 * time.Second
	udpBufSize       = 65535
)

// TunnelDialer abstracts the userspace netstack for SOCKS5 TCP/UDP forwarding and unit testing.
type TunnelDialer interface {
	DialContext(ctx context.Context, network, address string) (net.Conn, error)
	ListenUDP() (net.PacketConn, error)
	LookupContextHost(ctx context.Context, host string) ([]string, error)
}

// SOCKS5Server implements RFC 1928 + RFC 1929 SOCKS5 over a TunnelDialer.
type SOCKS5Server struct {
	Username string
	Password string
	Dialer   TunnelDialer
	ListenIP net.IP

	live *closerSet // open connections and UDP sockets, closed on shutdown; set by Serve
}

// closerSet tracks open sockets so Serve can close them all on shutdown.
type closerSet struct {
	mu     sync.Mutex
	closed bool
	items  map[io.Closer]struct{}
}

func newCloserSet() *closerSet {
	return &closerSet{items: make(map[io.Closer]struct{})}
}

// add tracks c. If the set is already closed, c is closed and add returns false.
// A nil set tracks nothing.
func (cs *closerSet) add(c io.Closer) bool {
	if cs == nil {
		return true
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.closed {
		_ = c.Close()
		return false
	}
	cs.items[c] = struct{}{}
	return true
}

func (cs *closerSet) remove(c io.Closer) {
	if cs == nil {
		return
	}
	cs.mu.Lock()
	delete(cs.items, c)
	cs.mu.Unlock()
}

// closeAll closes every tracked socket. Later add calls close their socket too.
func (cs *closerSet) closeAll() {
	if cs == nil {
		return
	}
	cs.mu.Lock()
	cs.closed = true
	list := make([]io.Closer, 0, len(cs.items))
	for c := range cs.items {
		list = append(list, c)
	}
	clear(cs.items)
	cs.mu.Unlock()
	for _, c := range list {
		_ = c.Close()
	}
}

func (s *SOCKS5Server) requiresAuth() bool {
	return s.Username != "" || s.Password != ""
}

// Serve accepts incoming SOCKS5 connections until the listener is closed or ctx is cancelled.
// On return every open connection is closed and all handlers have finished.
func (s *SOCKS5Server) Serve(ctx context.Context, ln net.Listener) error {
	var wg sync.WaitGroup
	s.live = newCloserSet()
	stopWatch := make(chan struct{})
	defer func() {
		close(stopWatch)
		s.live.closeAll()
		wg.Wait()
	}()

	go func() {
		select {
		case <-ctx.Done():
			_ = ln.Close()
			s.live.closeAll()
		case <-stopWatch:
		}
	}()

	for {
		conn, err := ln.Accept()
		if err != nil {
			select {
			case <-ctx.Done():
				return nil
			default:
			}
			if errors.Is(err, net.ErrClosed) {
				return nil
			}
			return err
		}

		if !s.live.add(conn) {
			continue
		}
		wg.Add(1)
		go func(c net.Conn) {
			defer wg.Done()
			defer s.live.remove(c)
			s.handleConn(ctx, c)
		}(conn)
	}
}

func (s *SOCKS5Server) handleConn(ctx context.Context, conn net.Conn) {
	defer conn.Close()

	_ = conn.SetDeadline(time.Now().Add(handshakeTimeout))
	if err := s.negotiateAuth(conn); err != nil {
		return
	}

	cmd, host, port, err := readRequest(conn)
	if err != nil {
		_ = writeReply(conn, repAddrNotSupported, nil)
		return
	}
	_ = conn.SetDeadline(time.Time{})

	switch cmd {
	case cmdConnect:
		s.handleConnect(ctx, conn, host, port)
	case cmdUDPAssociate:
		s.handleUDPAssociate(ctx, conn, host, port)
	default:
		_ = writeReply(conn, repCommandNotSupported, nil)
	}
}

func (s *SOCKS5Server) negotiateAuth(conn net.Conn) error {
	var hdr [2]byte
	if _, err := io.ReadFull(conn, hdr[:]); err != nil {
		return err
	}
	if hdr[0] != socks5Version {
		return fmt.Errorf("unsupported SOCKS version: %d", hdr[0])
	}
	nMethods := int(hdr[1])
	if nMethods == 0 {
		_, _ = conn.Write([]byte{socks5Version, authMethodNoAccept})
		return errors.New("no auth methods offered")
	}
	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(conn, methods); err != nil {
		return err
	}

	if s.requiresAuth() {
		if !containsByte(methods, authMethodUserPass) {
			_, _ = conn.Write([]byte{socks5Version, authMethodNoAccept})
			return errors.New("username/password auth required")
		}
		if _, err := conn.Write([]byte{socks5Version, authMethodUserPass}); err != nil {
			return err
		}
		return s.authenticateUserPass(conn)
	}

	if !containsByte(methods, authMethodNone) {
		_, _ = conn.Write([]byte{socks5Version, authMethodNoAccept})
		return errors.New("no-auth method not offered")
	}
	_, err := conn.Write([]byte{socks5Version, authMethodNone})
	return err
}

func (s *SOCKS5Server) authenticateUserPass(conn net.Conn) error {
	var verLen [2]byte
	if _, err := io.ReadFull(conn, verLen[:]); err != nil {
		return err
	}
	if verLen[0] != userPassAuthVersion {
		_, _ = conn.Write([]byte{userPassAuthVersion, authStatusFail})
		return fmt.Errorf("unsupported auth subnegotiation version: %d", verLen[0])
	}
	uLen := int(verLen[1])
	userBytes := make([]byte, uLen)
	if _, err := io.ReadFull(conn, userBytes); err != nil {
		return err
	}

	var pLenBuf [1]byte
	if _, err := io.ReadFull(conn, pLenBuf[:]); err != nil {
		return err
	}
	passBytes := make([]byte, int(pLenBuf[0]))
	if _, err := io.ReadFull(conn, passBytes); err != nil {
		return err
	}

	userOK := subtle.ConstantTimeCompare(userBytes, []byte(s.Username)) == 1
	passOK := subtle.ConstantTimeCompare(passBytes, []byte(s.Password)) == 1
	if !userOK || !passOK {
		_, _ = conn.Write([]byte{userPassAuthVersion, authStatusFail})
		return errors.New("invalid credentials")
	}
	_, err := conn.Write([]byte{userPassAuthVersion, authStatusOK})
	return err
}

func readRequest(r io.Reader) (cmd byte, host string, port uint16, err error) {
	var hdr [4]byte
	if _, err := io.ReadFull(r, hdr[:]); err != nil {
		return 0, "", 0, err
	}
	if hdr[0] != socks5Version {
		return 0, "", 0, fmt.Errorf("unsupported SOCKS version: %d", hdr[0])
	}
	cmd = hdr[1]
	atyp := hdr[3]

	host, port, err = readAddrPort(r, atyp)
	if err != nil {
		return 0, "", 0, err
	}
	return cmd, host, port, nil
}

func readAddrPort(r io.Reader, atyp byte) (string, uint16, error) {
	var host string
	switch atyp {
	case atypIPv4:
		var ip [4]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case atypIPv6:
		var ip [16]byte
		if _, err := io.ReadFull(r, ip[:]); err != nil {
			return "", 0, err
		}
		host = net.IP(ip[:]).String()
	case atypDomain:
		var lenBuf [1]byte
		if _, err := io.ReadFull(r, lenBuf[:]); err != nil {
			return "", 0, err
		}
		domain := make([]byte, int(lenBuf[0]))
		if _, err := io.ReadFull(r, domain); err != nil {
			return "", 0, err
		}
		host = string(domain)
	default:
		return "", 0, fmt.Errorf("unsupported ATYP: %d", atyp)
	}

	var portBuf [2]byte
	if _, err := io.ReadFull(r, portBuf[:]); err != nil {
		return "", 0, err
	}
	port := binary.BigEndian.Uint16(portBuf[:])
	return host, port, nil
}

func writeReply(w io.Writer, rep byte, bindAddr net.Addr) error {
	var ip net.IP
	var port uint16

	switch a := bindAddr.(type) {
	case *net.TCPAddr:
		ip = a.IP
		port = uint16(a.Port)
	case *net.UDPAddr:
		ip = a.IP
		port = uint16(a.Port)
	}

	var buf []byte
	if ip4 := ip.To4(); ip4 != nil {
		buf = make([]byte, 10)
		buf[0] = socks5Version
		buf[1] = rep
		buf[2] = 0x00
		buf[3] = atypIPv4
		copy(buf[4:8], ip4)
		binary.BigEndian.PutUint16(buf[8:10], port)
	} else if ip16 := ip.To16(); ip16 != nil {
		buf = make([]byte, 22)
		buf[0] = socks5Version
		buf[1] = rep
		buf[2] = 0x00
		buf[3] = atypIPv6
		copy(buf[4:20], ip16)
		binary.BigEndian.PutUint16(buf[20:22], port)
	} else {
		buf = make([]byte, 10)
		buf[0] = socks5Version
		buf[1] = rep
		buf[2] = 0x00
		buf[3] = atypIPv4
		binary.BigEndian.PutUint16(buf[8:10], port)
	}
	_, err := w.Write(buf)
	return err
}

func (s *SOCKS5Server) handleConnect(ctx context.Context, clientConn net.Conn, host string, port uint16) {
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))
	dialCtx, cancel := context.WithTimeout(ctx, 30*time.Second)
	remoteConn, err := s.Dialer.DialContext(dialCtx, "tcp", target)
	cancel()
	if err != nil {
		rep := repGeneralFailure
		if errors.Is(err, context.DeadlineExceeded) {
			rep = repConnectionRefused
		}
		_ = writeReply(clientConn, byte(rep), nil)
		return
	}
	if !s.live.add(remoteConn) {
		return
	}
	defer s.live.remove(remoteConn)
	defer remoteConn.Close()

	if err := writeReply(clientConn, repSuccess, remoteConn.LocalAddr()); err != nil {
		return
	}

	var wg sync.WaitGroup
	wg.Add(2)
	go func() {
		defer wg.Done()
		_, _ = io.Copy(remoteConn, clientConn)
		if cw, ok := remoteConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = remoteConn.Close()
		}
	}()
	go func() {
		defer wg.Done()
		_, _ = io.Copy(clientConn, remoteConn)
		if cw, ok := clientConn.(interface{ CloseWrite() error }); ok {
			_ = cw.CloseWrite()
		} else {
			_ = clientConn.Close()
		}
	}()
	wg.Wait()
}

// admitUDPSource reports whether a datagram from src may use an association.
// The source must be on the TCP peer's IP. If pinned is still zero, the first
// admitted source is pinned; after that only the pinned ip:port is accepted.
func admitUDPSource(pinned *netip.AddrPort, peer netip.Addr, src netip.AddrPort) bool {
	src = netip.AddrPortFrom(src.Addr().Unmap(), src.Port())
	if peer.IsValid() && src.Addr() != peer {
		return false
	}
	if !pinned.IsValid() {
		*pinned = src
		return true
	}
	return *pinned == src
}

// handleUDPAssociate relays UDP for one association. dstHost/dstPort are the
// DST.ADDR/DST.PORT from the request; a non-zero value pins the client's UDP address up front.
func (s *SOCKS5Server) handleUDPAssociate(ctx context.Context, tcpConn net.Conn, dstHost string, dstPort uint16) {
	bindIP := s.ListenIP
	if bindIP == nil {
		if ta, ok := tcpConn.LocalAddr().(*net.TCPAddr); ok {
			bindIP = ta.IP
		} else {
			bindIP = net.IPv4(127, 0, 0, 1)
		}
	}

	clientRelay, err := net.ListenPacket("udp", net.JoinHostPort(bindIP.String(), "0"))
	if err != nil {
		_ = writeReply(tcpConn, repGeneralFailure, nil)
		return
	}
	defer clientRelay.Close()
	if !s.live.add(clientRelay) {
		return
	}
	defer s.live.remove(clientRelay)

	tunRelay, err := s.Dialer.ListenUDP()
	if err != nil {
		_ = writeReply(tcpConn, repGeneralFailure, nil)
		return
	}
	defer tunRelay.Close()
	if !s.live.add(tunRelay) {
		return
	}
	defer s.live.remove(tunRelay)

	if err := writeReply(tcpConn, repSuccess, clientRelay.LocalAddr()); err != nil {
		return
	}

	var peerIP netip.Addr
	if ta, ok := tcpConn.RemoteAddr().(*net.TCPAddr); ok {
		if a, ok := netip.AddrFromSlice(ta.IP); ok {
			peerIP = a.Unmap()
		}
	}

	// Pin the client's UDP address from the request when it names one; otherwise the first datagram pins it.
	var pinned netip.AddrPort
	if a, err := netip.ParseAddr(dstHost); err == nil && !a.IsUnspecified() && dstPort != 0 {
		pinned = netip.AddrPortFrom(a.Unmap(), dstPort)
	}

	var clientAddrMu sync.RWMutex

	done := make(chan struct{})
	var closeOnce sync.Once
	shutdown := func() {
		closeOnce.Do(func() {
			close(done)
			_ = clientRelay.Close()
			_ = tunRelay.Close()
		})
	}
	defer shutdown()

	// Watch the TCP control connection; UDP association ends when it closes.
	go func() {
		var buf [1]byte
		for {
			if _, err := tcpConn.Read(buf[:]); err != nil {
				shutdown()
				return
			}
		}
	}()

	// Tunnel -> Client loopback relay
	var wg sync.WaitGroup
	wg.Add(1)
	go func() {
		defer wg.Done()
		buf := make([]byte, udpBufSize)
		for {
			n, remoteAddr, err := tunRelay.ReadFrom(buf)
			if err != nil {
				return
			}
			clientAddrMu.RLock()
			dst := pinned
			clientAddrMu.RUnlock()
			if !dst.IsValid() {
				continue
			}

			ua, ok := remoteAddr.(*net.UDPAddr)
			if !ok {
				continue
			}
			pkt, err := encodeUDPPacket(ua.IP, uint16(ua.Port), buf[:n])
			if err != nil {
				continue
			}
			_, _ = clientRelay.WriteTo(pkt, net.UDPAddrFromAddrPort(dst))
		}
	}()

	// Client loopback -> Tunnel relay
	buf := make([]byte, udpBufSize)
	for {
		n, srcAddr, err := clientRelay.ReadFrom(buf)
		if err != nil {
			break
		}
		ua, ok := srcAddr.(*net.UDPAddr)
		if !ok {
			continue
		}

		clientAddrMu.Lock()
		admitted := admitUDPSource(&pinned, peerIP, ua.AddrPort())
		clientAddrMu.Unlock()
		if !admitted {
			continue
		}

		host, port, payload, err := decodeUDPPacket(buf[:n])
		if err != nil {
			continue
		}
		dstIP, err := s.resolveUDPTarget(ctx, host)
		if err != nil {
			continue
		}
		_, _ = tunRelay.WriteTo(payload, &net.UDPAddr{IP: dstIP, Port: int(port)})
	}

	shutdown()
	wg.Wait()
}

func (s *SOCKS5Server) resolveUDPTarget(ctx context.Context, host string) (net.IP, error) {
	if addr, err := netip.ParseAddr(host); err == nil {
		return net.IP(addr.AsSlice()), nil
	}
	resCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	addrs, err := s.Dialer.LookupContextHost(resCtx, host)
	if err != nil || len(addrs) == 0 {
		return nil, fmt.Errorf("resolve %q: %w", host, err)
	}
	addr, err := netip.ParseAddr(addrs[0])
	if err != nil {
		return nil, err
	}
	return net.IP(addr.AsSlice()), nil
}

// encodeUDPPacket wraps a UDP payload in a RFC 1928 SOCKS5 UDP request/response header.
func encodeUDPPacket(ip net.IP, port uint16, payload []byte) ([]byte, error) {
	if ip4 := ip.To4(); ip4 != nil {
		pkt := make([]byte, 10+len(payload))
		pkt[3] = atypIPv4
		copy(pkt[4:8], ip4)
		binary.BigEndian.PutUint16(pkt[8:10], port)
		copy(pkt[10:], payload)
		return pkt, nil
	}
	if ip16 := ip.To16(); ip16 != nil {
		pkt := make([]byte, 22+len(payload))
		pkt[3] = atypIPv6
		copy(pkt[4:20], ip16)
		binary.BigEndian.PutUint16(pkt[20:22], port)
		copy(pkt[22:], payload)
		return pkt, nil
	}
	return nil, errors.New("invalid IP address")
}

// decodeUDPPacket parses a RFC 1928 SOCKS5 UDP datagram, rejecting fragmented packets (FRAG != 0).
func decodeUDPPacket(pkt []byte) (host string, port uint16, payload []byte, err error) {
	if len(pkt) < 4 {
		return "", 0, nil, errors.New("packet too short")
	}
	if pkt[2] != 0x00 {
		return "", 0, nil, errors.New("fragmented UDP packets are not supported")
	}
	atyp := pkt[3]
	off := 4

	switch atyp {
	case atypIPv4:
		if len(pkt) < off+4+2 {
			return "", 0, nil, errors.New("truncated IPv4 UDP header")
		}
		host = net.IP(pkt[off : off+4]).String()
		off += 4
	case atypIPv6:
		if len(pkt) < off+16+2 {
			return "", 0, nil, errors.New("truncated IPv6 UDP header")
		}
		host = net.IP(pkt[off : off+16]).String()
		off += 16
	case atypDomain:
		if len(pkt) < off+1 {
			return "", 0, nil, errors.New("truncated domain length")
		}
		dLen := int(pkt[off])
		off++
		if len(pkt) < off+dLen+2 {
			return "", 0, nil, errors.New("truncated domain UDP header")
		}
		host = string(pkt[off : off+dLen])
		off += dLen
	default:
		return "", 0, nil, fmt.Errorf("unsupported ATYP: %d", atyp)
	}

	port = binary.BigEndian.Uint16(pkt[off : off+2])
	off += 2
	return host, port, pkt[off:], nil
}

func containsByte(haystack []byte, needle byte) bool {
	for _, b := range haystack {
		if b == needle {
			return true
		}
	}
	return false
}
