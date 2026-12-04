// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"io"
	"net"
	"net/netip"
	"strings"
	"sync"
	"testing"
	"time"
)

func testKeyBase64(fill byte) (string, string) {
	raw := bytes.Repeat([]byte{fill}, 32)
	return base64.StdEncoding.EncodeToString(raw), hex.EncodeToString(raw)
}

func TestConfigAndUAPIBuilder(t *testing.T) {
	privB64, privHex := testKeyBase64(0x11)
	pubB64, pubHex := testKeyBase64(0x22)
	pskB64, pskHex := testKeyBase64(0x33)

	jc := uint16(4)
	jmin := uint16(40)
	jmax := uint16(70)
	s1 := uint16(15)
	s2 := uint16(25)
	h1 := uint32(101)
	h2 := uint32(202)
	h3 := uint32(303)
	h4 := uint32(404)

	t.Run("full config with AWG params", func(t *testing.T) {
		raw := map[string]any{
			"listen":          "127.0.0.1:1080",
			"username":        "u",
			"password":        "p",
			"private_key":     privB64,
			"peer_public_key": pubB64,
			"pre_shared_key":  pskB64,
			"endpoint":        "198.51.100.1:51820",
			"local_addresses": []string{"10.8.0.2/24", "fd00::2/64"},
			"mtu":             1380,
			"jc":              jc,
			"jmin":            jmin,
			"jmax":            jmax,
			"s1":              s1,
			"s2":              s2,
			"h1":              h1,
			"h2":              h2,
			"h3":              h3,
			"h4":              h4,
		}
		data, err := json.Marshal(raw)
		if err != nil {
			t.Fatalf("marshal: %v", err)
		}
		var cfg Config
		if err := json.Unmarshal(data, &cfg); err != nil {
			t.Fatalf("unmarshal: %v", err)
		}
		if err := validateConfig(&cfg); err != nil {
			t.Fatalf("validateConfig: %v", err)
		}

		addrs, err := parseLocalAddresses(cfg.LocalAddresses)
		if err != nil {
			t.Fatalf("parseLocalAddresses: %v", err)
		}
		if len(addrs) != 2 || addrs[0] != netip.MustParseAddr("10.8.0.2") || addrs[1] != netip.MustParseAddr("fd00::2") {
			t.Fatalf("unexpected local addresses: %v", addrs)
		}

		uapi, err := buildUAPI(&cfg, "198.51.100.1:51820")
		if err != nil {
			t.Fatalf("buildUAPI: %v", err)
		}

		for _, want := range []string{
			"private_key=" + privHex + "\n",
			"jc=4\n",
			"jmin=40\n",
			"jmax=70\n",
			"s1=15\n",
			"s2=25\n",
			"h1=101\n",
			"h2=202\n",
			"h3=303\n",
			"h4=404\n",
			"public_key=" + pubHex + "\n",
			"preshared_key=" + pskHex + "\n",
			"endpoint=198.51.100.1:51820\n",
			"allowed_ip=0.0.0.0/0\n",
			"allowed_ip=::/0\n",
			"persistent_keepalive_interval=25\n",
		} {
			if !strings.Contains(uapi, want) {
				t.Errorf("UAPI missing %q\ngot:\n%s", want, uapi)
			}
		}
	})

	t.Run("optional AWG params and psk omitted when nil", func(t *testing.T) {
		cfg := Config{
			Listen:        "[::1]:1080",
			Username:      "u",
			Password:      "p",
			PrivateKey:    privB64,
			PeerPublicKey: pubB64,
			Endpoint:      "198.51.100.1:51820",
		}
		if err := validateConfig(&cfg); err != nil {
			t.Fatalf("validateConfig: %v", err)
		}
		addrs, err := parseLocalAddresses(cfg.LocalAddresses)
		if err != nil {
			t.Fatalf("parseLocalAddresses: %v", err)
		}
		if len(addrs) != 1 || addrs[0] != netip.MustParseAddr("10.0.0.2") {
			t.Fatalf("expected fallback 10.0.0.2, got %v", addrs)
		}

		uapi, err := buildUAPI(&cfg, "198.51.100.1:51820")
		if err != nil {
			t.Fatalf("buildUAPI: %v", err)
		}
		for _, unwanted := range []string{"jc=", "jmin=", "jmax=", "s1=", "s2=", "h1=", "h2=", "h3=", "h4=", "preshared_key="} {
			if strings.Contains(uapi, unwanted) {
				t.Errorf("UAPI should omit %q when nil/empty\ngot:\n%s", unwanted, uapi)
			}
		}
	})

	t.Run("rejects non-loopback listen address", func(t *testing.T) {
		cfg := Config{
			Listen:        "0.0.0.0:1080",
			PrivateKey:    privB64,
			PeerPublicKey: pubB64,
			Endpoint:      "198.51.100.1:51820",
		}
		if err := validateConfig(&cfg); err == nil {
			t.Fatal("expected error for non-loopback listen address")
		}
	})
}

type mockDialer struct {
	dialFunc   func(ctx context.Context, network, address string) (net.Conn, error)
	listenUDP  func() (net.PacketConn, error)
	lookupFunc func(ctx context.Context, host string) ([]string, error)
}

func (m *mockDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return m.dialFunc(ctx, network, address)
}

func (m *mockDialer) ListenUDP() (net.PacketConn, error) {
	if m.listenUDP != nil {
		return m.listenUDP()
	}
	return net.ListenPacket("udp", "127.0.0.1:0")
}

func (m *mockDialer) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	if m.lookupFunc != nil {
		return m.lookupFunc(ctx, host)
	}
	return []string{"127.0.0.1"}, nil
}

func startTestSOCKS5(t *testing.T, srv *SOCKS5Server) (string, func()) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = srv.Serve(ctx, ln)
	}()
	return ln.Addr().String(), func() {
		cancel()
		_ = ln.Close()
		<-done
	}
}

func socks5AuthHandshake(t *testing.T, conn net.Conn, user, pass string) byte {
	t.Helper()
	if _, err := conn.Write([]byte{0x05, 0x01, 0x02}); err != nil {
		t.Fatalf("write methods: %v", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(conn, sel[:]); err != nil {
		t.Fatalf("read method selection: %v", err)
	}
	if sel[0] != 0x05 || sel[1] != 0x02 {
		t.Fatalf("unexpected method selection: %v", sel)
	}

	req := make([]byte, 0, 3+len(user)+len(pass))
	req = append(req, 0x01, byte(len(user)))
	req = append(req, user...)
	req = append(req, byte(len(pass)))
	req = append(req, pass...)
	if _, err := conn.Write(req); err != nil {
		t.Fatalf("write auth req: %v", err)
	}
	var resp [2]byte
	if _, err := io.ReadFull(conn, resp[:]); err != nil {
		t.Fatalf("read auth resp: %v", err)
	}
	return resp[1]
}

func TestSOCKS5AuthAndConnect(t *testing.T) {
	var mu sync.Mutex
	var dialedTarget string

	srv := &SOCKS5Server{
		Username: "alice",
		Password: "s3cr3t-password",
		ListenIP: net.IPv4(127, 0, 0, 1),
		Dialer: &mockDialer{
			dialFunc: func(ctx context.Context, network, address string) (net.Conn, error) {
				mu.Lock()
				dialedTarget = address
				mu.Unlock()

				c1, c2 := net.Pipe()
				go func() {
					defer c2.Close()
					_, _ = io.Copy(c2, c2)
				}()
				return c1, nil
			},
		},
	}

	addr, stop := startTestSOCKS5(t, srv)
	defer stop()

	t.Run("rejects wrong password", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		if status := socks5AuthHandshake(t, c, "alice", "wrong"); status != authStatusFail {
			t.Fatalf("expected auth fail (1), got %d", status)
		}
	})

	t.Run("rejects no-auth when credentials configured", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()
		if _, err := c.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatalf("write: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(c, sel[:]); err != nil {
			t.Fatalf("read: %v", err)
		}
		if sel[1] != authMethodNoAccept {
			t.Fatalf("expected 0xFF, got 0x%02x", sel[1])
		}
	})

	t.Run("accepts valid auth and relays TCP CONNECT domain", func(t *testing.T) {
		c, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial: %v", err)
		}
		defer c.Close()

		if status := socks5AuthHandshake(t, c, "alice", "s3cr3t-password"); status != authStatusOK {
			t.Fatalf("expected auth ok (0), got %d", status)
		}

		host := "example.com"
		req := make([]byte, 0, 7+len(host))
		req = append(req, 0x05, cmdConnect, 0x00, atypDomain, byte(len(host)))
		req = append(req, host...)
		req = binary.BigEndian.AppendUint16(req, 443)
		if _, err := c.Write(req); err != nil {
			t.Fatalf("write connect: %v", err)
		}

		var rep [10]byte
		if _, err := io.ReadFull(c, rep[:]); err != nil {
			t.Fatalf("read connect reply: %v", err)
		}
		if rep[1] != repSuccess {
			t.Fatalf("expected repSuccess, got %d", rep[1])
		}

		mu.Lock()
		gotTarget := dialedTarget
		mu.Unlock()
		if gotTarget != "example.com:443" {
			t.Fatalf("expected dialed target example.com:443, got %q", gotTarget)
		}

		msg := []byte("ping-over-socks5")
		if _, err := c.Write(msg); err != nil {
			t.Fatalf("write payload: %v", err)
		}
		echo := make([]byte, len(msg))
		if _, err := io.ReadFull(c, echo); err != nil {
			t.Fatalf("read echo: %v", err)
		}
		if !bytes.Equal(echo, msg) {
			t.Fatalf("expected %q, got %q", msg, echo)
		}
	})
}

func TestUDPPacketFramingAndAssociate(t *testing.T) {
	t.Run("encode and decode IPv4/IPv6/domain", func(t *testing.T) {
		pkt4, err := encodeUDPPacket(net.IPv4(1, 1, 1, 1), 53, []byte("dns-q"))
		if err != nil {
			t.Fatalf("encode IPv4: %v", err)
		}
		h, p, data, err := decodeUDPPacket(pkt4)
		if err != nil {
			t.Fatalf("decode IPv4: %v", err)
		}
		if h != "1.1.1.1" || p != 53 || string(data) != "dns-q" {
			t.Fatalf("unexpected IPv4 decode: %s:%d %q", h, p, data)
		}

		pkt6, err := encodeUDPPacket(net.ParseIP("2001:db8::1"), 5353, []byte("v6"))
		if err != nil {
			t.Fatalf("encode IPv6: %v", err)
		}
		h, p, data, err = decodeUDPPacket(pkt6)
		if err != nil {
			t.Fatalf("decode IPv6: %v", err)
		}
		if h != "2001:db8::1" || p != 5353 || string(data) != "v6" {
			t.Fatalf("unexpected IPv6 decode: %s:%d %q", h, p, data)
		}

		// Domain packet
		dom := "dns.example"
		pktDom := make([]byte, 0, 7+len(dom)+4)
		pktDom = append(pktDom, 0x00, 0x00, 0x00, atypDomain, byte(len(dom)))
		pktDom = append(pktDom, dom...)
		pktDom = binary.BigEndian.AppendUint16(pktDom, 853)
		pktDom = append(pktDom, []byte("ping")...)
		h, p, data, err = decodeUDPPacket(pktDom)
		if err != nil {
			t.Fatalf("decode domain: %v", err)
		}
		if h != dom || p != 853 || string(data) != "ping" {
			t.Fatalf("unexpected domain decode: %s:%d %q", h, p, data)
		}

		// Reject fragmented packet (FRAG != 0)
		pkt4[2] = 0x01
		if _, _, _, err := decodeUDPPacket(pkt4); err == nil {
			t.Fatal("expected error for fragmented UDP packet")
		}
	})

	t.Run("UDP ASSOCIATE relay", func(t *testing.T) {
		echoConn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen echo udp: %v", err)
		}
		defer echoConn.Close()
		echoAddr := echoConn.LocalAddr().(*net.UDPAddr)

		go func() {
			buf := make([]byte, 2048)
			for {
				n, addr, err := echoConn.ReadFrom(buf)
				if err != nil {
					return
				}
				_, _ = echoConn.WriteTo(buf[:n], addr)
			}
		}()

		srv := &SOCKS5Server{
			ListenIP: net.IPv4(127, 0, 0, 1),
			Dialer:   &mockDialer{},
		}
		addr, stop := startTestSOCKS5(t, srv)
		defer stop()

		tcpConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
		if err != nil {
			t.Fatalf("dial tcp: %v", err)
		}
		defer tcpConn.Close()

		if _, err := tcpConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
			t.Fatalf("write method: %v", err)
		}
		var sel [2]byte
		if _, err := io.ReadFull(tcpConn, sel[:]); err != nil {
			t.Fatalf("read method: %v", err)
		}
		if sel[1] != authMethodNone {
			t.Fatalf("expected no-auth, got %d", sel[1])
		}

		// UDP ASSOCIATE 0.0.0.0:0
		if _, err := tcpConn.Write([]byte{0x05, cmdUDPAssociate, 0x00, atypIPv4, 0, 0, 0, 0, 0, 0}); err != nil {
			t.Fatalf("write udp associate: %v", err)
		}
		var rep [10]byte
		if _, err := io.ReadFull(tcpConn, rep[:]); err != nil {
			t.Fatalf("read udp associate reply: %v", err)
		}
		if rep[1] != repSuccess {
			t.Fatalf("expected repSuccess, got %d", rep[1])
		}
		relayPort := binary.BigEndian.Uint16(rep[8:10])
		relayAddr := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(relayPort)}

		clientUDP, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatalf("listen client udp: %v", err)
		}
		defer clientUDP.Close()
		_ = clientUDP.SetDeadline(time.Now().Add(3 * time.Second))

		pkt, err := encodeUDPPacket(echoAddr.IP, uint16(echoAddr.Port), []byte("hello-udp"))
		if err != nil {
			t.Fatalf("encode udp packet: %v", err)
		}
		if _, err := clientUDP.WriteTo(pkt, relayAddr); err != nil {
			t.Fatalf("write udp to relay: %v", err)
		}

		buf := make([]byte, 2048)
		n, _, err := clientUDP.ReadFrom(buf)
		if err != nil {
			t.Fatalf("read udp from relay: %v", err)
		}
		_, _, payload, err := decodeUDPPacket(buf[:n])
		if err != nil {
			t.Fatalf("decode udp response: %v", err)
		}
		if string(payload) != "hello-udp" {
			t.Fatalf("expected hello-udp, got %q", payload)
		}
	})
}

// openUDPAssociate runs no-auth negotiation and UDP ASSOCIATE with the given DST bytes
// (ATYP onward). It returns the relay address and the TCP control connection.
func openUDPAssociate(t *testing.T, addr string, dst []byte) (*net.UDPAddr, net.Conn) {
	t.Helper()
	tcpConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial tcp: %v", err)
	}
	t.Cleanup(func() { _ = tcpConn.Close() })
	if _, err := tcpConn.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write method: %v", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(tcpConn, sel[:]); err != nil || sel[1] != authMethodNone {
		t.Fatalf("method selection: %v (%d)", err, sel[1])
	}
	req := append([]byte{0x05, cmdUDPAssociate, 0x00}, dst...)
	if _, err := tcpConn.Write(req); err != nil {
		t.Fatalf("write udp associate: %v", err)
	}
	var rep [10]byte
	if _, err := io.ReadFull(tcpConn, rep[:]); err != nil || rep[1] != repSuccess {
		t.Fatalf("udp associate reply: %v (rep %d)", err, rep[1])
	}
	relay := &net.UDPAddr{IP: net.IP(rep[4:8]), Port: int(binary.BigEndian.Uint16(rep[8:10]))}
	return relay, tcpConn
}

func TestUDPRelayPinsClientSource(t *testing.T) {
	echoConn, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen echo udp: %v", err)
	}
	defer echoConn.Close()
	echoAddr := echoConn.LocalAddr().(*net.UDPAddr)
	go func() {
		buf := make([]byte, 2048)
		for {
			n, addr, err := echoConn.ReadFrom(buf)
			if err != nil {
				return
			}
			_, _ = echoConn.WriteTo(buf[:n], addr)
		}
	}()

	addr, stop := startTestSOCKS5(t, &SOCKS5Server{ListenIP: net.IPv4(127, 0, 0, 1), Dialer: &mockDialer{}})
	defer stop()

	send := func(from net.PacketConn, relay *net.UDPAddr, payload string) {
		t.Helper()
		pkt, err := encodeUDPPacket(echoAddr.IP, uint16(echoAddr.Port), []byte(payload))
		if err != nil {
			t.Fatalf("encode: %v", err)
		}
		if _, err := from.WriteTo(pkt, relay); err != nil {
			t.Fatalf("write: %v", err)
		}
	}
	expectReply := func(c net.PacketConn, want string) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(2 * time.Second))
		buf := make([]byte, 2048)
		n, _, err := c.ReadFrom(buf)
		if err != nil {
			t.Fatalf("expected reply %q: %v", want, err)
		}
		_, _, payload, err := decodeUDPPacket(buf[:n])
		if err != nil || string(payload) != want {
			t.Fatalf("expected reply %q, got %q (err %v)", want, payload, err)
		}
	}
	expectSilence := func(c net.PacketConn) {
		t.Helper()
		_ = c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
		buf := make([]byte, 2048)
		if n, _, err := c.ReadFrom(buf); err == nil {
			t.Fatalf("unexpected reply of %d bytes", n)
		}
	}

	t.Run("first datagram pins the client", func(t *testing.T) {
		relay, _ := openUDPAssociate(t, addr, []byte{atypIPv4, 0, 0, 0, 0, 0, 0})
		pinned, _ := net.ListenPacket("udp", "127.0.0.1:0")
		defer pinned.Close()
		intruder, _ := net.ListenPacket("udp", "127.0.0.1:0")
		defer intruder.Close()

		send(pinned, relay, "first")
		expectReply(pinned, "first")

		send(intruder, relay, "evil")
		expectSilence(intruder)
		expectSilence(pinned)

		send(pinned, relay, "second")
		expectReply(pinned, "second")
	})

	t.Run("request address pins the client", func(t *testing.T) {
		pinned, _ := net.ListenPacket("udp", "127.0.0.1:0")
		defer pinned.Close()
		intruder, _ := net.ListenPacket("udp", "127.0.0.1:0")
		defer intruder.Close()
		port := uint16(pinned.LocalAddr().(*net.UDPAddr).Port)
		dst := []byte{atypIPv4, 127, 0, 0, 1, byte(port >> 8), byte(port)}
		relay, _ := openUDPAssociate(t, addr, dst)

		send(intruder, relay, "evil")
		expectSilence(intruder)
		expectSilence(pinned)

		send(pinned, relay, "ok")
		expectReply(pinned, "ok")
	})
}

func TestServeShutdownClosesIdleConnections(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	srv := &SOCKS5Server{ListenIP: net.IPv4(127, 0, 0, 1), Dialer: &mockDialer{}}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ctx, ln) }()

	idle, err := net.DialTimeout("tcp", ln.Addr().String(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer idle.Close()
	// Finish method selection so the handler is parked waiting for a request.
	if _, err := idle.Write([]byte{0x05, 0x01, 0x00}); err != nil {
		t.Fatalf("write method: %v", err)
	}
	var sel [2]byte
	if _, err := io.ReadFull(idle, sel[:]); err != nil {
		t.Fatalf("read method: %v", err)
	}

	cancel()
	select {
	case err := <-served:
		if err != nil {
			t.Fatalf("Serve returned error: %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Serve did not return within 2s of cancel with an idle connection open")
	}
}
