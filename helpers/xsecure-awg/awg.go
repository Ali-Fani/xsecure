// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"

	"github.com/amnezia-vpn/amneziawg-go/conn"
	"github.com/amnezia-vpn/amneziawg-go/device"
	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

const (
	defaultMTU       = 1420
	defaultLocalCIDR = "10.0.0.2/32"
)

// Config matches the awg.json schema emitted by xsecure-core.
type Config struct {
	Listen         string   `json:"listen"`
	Username       string   `json:"username"`
	Password       string   `json:"password"`
	PrivateKey     string   `json:"private_key"`
	PeerPublicKey  string   `json:"peer_public_key"`
	PreSharedKey   string   `json:"pre_shared_key,omitempty"`
	Endpoint       string   `json:"endpoint"`
	LocalAddresses []string `json:"local_addresses"`
	DNS            []string `json:"dns,omitempty"`
	MTU            int      `json:"mtu,omitempty"`
	Jc             *uint16  `json:"jc,omitempty"`
	Jmin           *uint16  `json:"jmin,omitempty"`
	Jmax           *uint16  `json:"jmax,omitempty"`
	S1             *uint16  `json:"s1,omitempty"`
	S2             *uint16  `json:"s2,omitempty"`
	H1             *uint32  `json:"h1,omitempty"`
	H2             *uint32  `json:"h2,omitempty"`
	H3             *uint32  `json:"h3,omitempty"`
	H4             *uint32  `json:"h4,omitempty"`
}

// LoadConfig reads, parses, and validates an awg.json configuration file.
func LoadConfig(path string) (*Config, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read config: %w", err)
	}
	var cfg Config
	if err := json.Unmarshal(raw, &cfg); err != nil {
		return nil, fmt.Errorf("parse config JSON: %w", err)
	}
	if err := validateConfig(&cfg); err != nil {
		return nil, err
	}
	return &cfg, nil
}

func validateConfig(cfg *Config) error {
	if _, err := validateLoopbackAddr(cfg.Listen); err != nil {
		return fmt.Errorf("invalid listen address: %w", err)
	}
	// Without credentials the SOCKS5 listener would accept any local process.
	if cfg.Username == "" || cfg.Password == "" {
		return errors.New("username and password are required for the SOCKS5 listener")
	}
	if _, err := base64KeyToHex(cfg.PrivateKey); err != nil {
		return fmt.Errorf("invalid private_key: %w", err)
	}
	if _, err := base64KeyToHex(cfg.PeerPublicKey); err != nil {
		return fmt.Errorf("invalid peer_public_key: %w", err)
	}
	if cfg.PreSharedKey != "" {
		if _, err := base64KeyToHex(cfg.PreSharedKey); err != nil {
			return fmt.Errorf("invalid pre_shared_key: %w", err)
		}
	}
	if strings.TrimSpace(cfg.Endpoint) == "" {
		return errors.New("endpoint is required")
	}
	if _, _, err := net.SplitHostPort(cfg.Endpoint); err != nil {
		return fmt.Errorf("invalid endpoint %q: %w", cfg.Endpoint, err)
	}
	if _, err := parseLocalAddresses(cfg.LocalAddresses); err != nil {
		return err
	}
	if _, err := parseDNSServers(cfg.DNS); err != nil {
		return err
	}
	return nil
}

func validateLoopbackAddr(listen string) (netip.AddrPort, error) {
	if strings.TrimSpace(listen) == "" {
		return netip.AddrPort{}, errors.New("listen address is required")
	}
	ap, err := netip.ParseAddrPort(listen)
	if err != nil {
		return netip.AddrPort{}, fmt.Errorf("expected ip:port (%w)", err)
	}
	if !ap.Addr().IsLoopback() {
		return netip.AddrPort{}, fmt.Errorf("address %s is not loopback", ap.Addr())
	}
	return ap, nil
}

func base64KeyToHex(b64 string) (string, error) {
	s := strings.TrimSpace(b64)
	if s == "" {
		return "", errors.New("empty key")
	}
	raw, err := base64.StdEncoding.DecodeString(s)
	if err != nil {
		raw, err = base64.RawStdEncoding.DecodeString(s)
		if err != nil {
			return "", fmt.Errorf("base64 decode: %w", err)
		}
	}
	if len(raw) != 32 {
		return "", fmt.Errorf("expected 32-byte key, got %d bytes", len(raw))
	}
	return hex.EncodeToString(raw), nil
}

func parseLocalAddresses(cidrs []string) ([]netip.Addr, error) {
	if len(cidrs) == 0 {
		p := netip.MustParsePrefix(defaultLocalCIDR)
		return []netip.Addr{p.Addr()}, nil
	}
	addrs := make([]netip.Addr, 0, len(cidrs))
	for _, entry := range cidrs {
		s := strings.TrimSpace(entry)
		if s == "" {
			continue
		}
		if p, err := netip.ParsePrefix(s); err == nil {
			addrs = append(addrs, p.Addr())
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
			continue
		}
		return nil, fmt.Errorf("invalid local_address %q", entry)
	}
	if len(addrs) == 0 {
		p := netip.MustParsePrefix(defaultLocalCIDR)
		return []netip.Addr{p.Addr()}, nil
	}
	return addrs, nil
}

func parseDNSServers(entries []string) ([]netip.Addr, error) {
	addrs := make([]netip.Addr, 0, len(entries))
	for _, entry := range entries {
		s := strings.TrimSpace(entry)
		a, err := netip.ParseAddr(s)
		if err != nil {
			return nil, fmt.Errorf("invalid dns %q: expected IP address", entry)
		}
		addrs = append(addrs, a)
	}
	return addrs, nil
}

func resolveEndpoint(endpoint string) (string, error) {
	host, port, err := net.SplitHostPort(endpoint)
	if err != nil {
		return "", fmt.Errorf("split endpoint %q: %w", endpoint, err)
	}
	if ip, err := netip.ParseAddr(host); err == nil {
		return net.JoinHostPort(ip.String(), port), nil
	}
	udpAddr, err := net.ResolveUDPAddr("udp", endpoint)
	if err != nil {
		return "", fmt.Errorf("resolve endpoint %q: %w", endpoint, err)
	}
	return udpAddr.String(), nil
}

func buildUAPI(cfg *Config, resolvedEndpoint string) (string, error) {
	privHex, err := base64KeyToHex(cfg.PrivateKey)
	if err != nil {
		return "", fmt.Errorf("private_key: %w", err)
	}
	pubHex, err := base64KeyToHex(cfg.PeerPublicKey)
	if err != nil {
		return "", fmt.Errorf("peer_public_key: %w", err)
	}

	var b strings.Builder
	fmt.Fprintf(&b, "private_key=%s\n", privHex)

	if cfg.Jc != nil {
		fmt.Fprintf(&b, "jc=%d\n", *cfg.Jc)
	}
	if cfg.Jmin != nil {
		fmt.Fprintf(&b, "jmin=%d\n", *cfg.Jmin)
	}
	if cfg.Jmax != nil {
		fmt.Fprintf(&b, "jmax=%d\n", *cfg.Jmax)
	}
	if cfg.S1 != nil {
		fmt.Fprintf(&b, "s1=%d\n", *cfg.S1)
	}
	if cfg.S2 != nil {
		fmt.Fprintf(&b, "s2=%d\n", *cfg.S2)
	}
	if cfg.H1 != nil {
		fmt.Fprintf(&b, "h1=%d\n", *cfg.H1)
	}
	if cfg.H2 != nil {
		fmt.Fprintf(&b, "h2=%d\n", *cfg.H2)
	}
	if cfg.H3 != nil {
		fmt.Fprintf(&b, "h3=%d\n", *cfg.H3)
	}
	if cfg.H4 != nil {
		fmt.Fprintf(&b, "h4=%d\n", *cfg.H4)
	}

	fmt.Fprintf(&b, "public_key=%s\n", pubHex)
	if cfg.PreSharedKey != "" {
		pskHex, err := base64KeyToHex(cfg.PreSharedKey)
		if err != nil {
			return "", fmt.Errorf("pre_shared_key: %w", err)
		}
		fmt.Fprintf(&b, "preshared_key=%s\n", pskHex)
	}
	fmt.Fprintf(&b, "endpoint=%s\n", resolvedEndpoint)
	b.WriteString("allowed_ip=0.0.0.0/0\n")
	b.WriteString("allowed_ip=::/0\n")
	b.WriteString("persistent_keepalive_interval=25\n")

	return b.String(), nil
}

// StartTunnel initializes the userspace netstack TUN and AmneziaWG device.
func StartTunnel(cfg *Config) (*device.Device, *netstack.Net, error) {
	localAddrs, err := parseLocalAddresses(cfg.LocalAddresses)
	if err != nil {
		return nil, nil, err
	}
	mtu := cfg.MTU
	if mtu <= 0 {
		mtu = defaultMTU
	}

	dns, err := parseDNSServers(cfg.DNS)
	if err != nil {
		return nil, nil, err
	}
	if len(dns) == 0 {
		fmt.Fprintln(os.Stderr, "warning: no dns configured; domain targets will not resolve through the tunnel")
	}

	tunDev, tnet, err := netstack.CreateNetTUN(localAddrs, dns, mtu)
	if err != nil {
		return nil, nil, fmt.Errorf("create netstack TUN: %w", err)
	}

	dev := device.NewDevice(tunDev, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "(awg) "))

	resolvedEndpoint, err := resolveEndpoint(cfg.Endpoint)
	if err != nil {
		dev.Close()
		return nil, nil, err
	}

	uapi, err := buildUAPI(cfg, resolvedEndpoint)
	if err != nil {
		dev.Close()
		return nil, nil, err
	}

	if err := dev.IpcSet(uapi); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("apply UAPI config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, nil, fmt.Errorf("bring device up: %w", err)
	}
	return dev, tnet, nil
}
