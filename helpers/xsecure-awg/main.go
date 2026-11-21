// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"context"
	"flag"
	"fmt"
	"net"
	"os"
	"os/signal"
	"syscall"

	"github.com/amnezia-vpn/amneziawg-go/tun/netstack"
)

type netstackDialer struct {
	tnet *netstack.Net
}

func (d netstackDialer) DialContext(ctx context.Context, network, address string) (net.Conn, error) {
	return d.tnet.DialContext(ctx, network, address)
}

func (d netstackDialer) ListenUDP() (net.PacketConn, error) {
	return d.tnet.ListenUDP(nil)
}

func (d netstackDialer) LookupContextHost(ctx context.Context, host string) ([]string, error) {
	return d.tnet.LookupContextHost(ctx, host)
}

func main() {
	configPath := flag.String("config", "", "path to awg.json configuration file")
	flag.Parse()

	if *configPath == "" {
		fmt.Fprintln(os.Stderr, "error: -config is required")
		os.Exit(2)
	}

	cfg, err := LoadConfig(*configPath)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	listenAP, err := validateLoopbackAddr(cfg.Listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: %v\n", err)
		os.Exit(1)
	}

	dev, tnet, err := StartTunnel(cfg)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: start tunnel: %v\n", err)
		os.Exit(1)
	}
	defer dev.Close()

	ln, err := net.Listen("tcp", cfg.Listen)
	if err != nil {
		fmt.Fprintf(os.Stderr, "error: listen %s: %v\n", cfg.Listen, err)
		os.Exit(1)
	}
	defer ln.Close()

	srv := &SOCKS5Server{
		Username: cfg.Username,
		Password: cfg.Password,
		Dialer:   netstackDialer{tnet: tnet},
		ListenIP: net.IP(listenAP.Addr().AsSlice()),
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	go func() {
		<-ctx.Done()
		_ = ln.Close()
		dev.Close()
	}()

	fmt.Printf("xsecure-awg listening on %s\n", ln.Addr().String())
	if err := srv.Serve(ctx, ln); err != nil {
		fmt.Fprintf(os.Stderr, "error: serve: %v\n", err)
		os.Exit(1)
	}
}
