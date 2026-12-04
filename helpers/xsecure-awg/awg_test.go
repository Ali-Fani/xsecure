// SPDX-License-Identifier: GPL-3.0-or-later

package main

import "testing"

func TestValidateConfigDNS(t *testing.T) {
	base := func() Config {
		return Config{
			PrivateKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			PeerPublicKey:  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
			Endpoint:       "198.51.100.1:51820",
			Listen:         "127.0.0.1:1080",
			LocalAddresses: []string{"10.0.0.2/32"},
		}
	}

	tests := []struct {
		name    string
		dns     []string
		wantErr bool
	}{
		{name: "nil", dns: nil, wantErr: false},
		{name: "valid", dns: []string{"1.1.1.1", "2606:4700:4700::1111"}, wantErr: false},
		{name: "hostname", dns: []string{"example.com"}, wantErr: true},
		{name: "empty", dns: []string{""}, wantErr: true},
		{name: "cidr", dns: []string{"1.1.1.1/32"}, wantErr: true},
		{name: "bad IP", dns: []string{"999.1.1.1"}, wantErr: true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := base()
			cfg.DNS = tt.dns
			err := validateConfig(&cfg)
			if tt.wantErr && err == nil {
				t.Fatalf("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
		})
	}
}
