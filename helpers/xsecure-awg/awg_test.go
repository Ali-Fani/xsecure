// SPDX-License-Identifier: GPL-3.0-or-later

package main

import (
	"strings"
	"testing"
)

func validBaseConfig() Config {
	return Config{
		Username:       "u",
		Password:       "p",
		PrivateKey:     "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		PeerPublicKey:  "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
		Endpoint:       "198.51.100.1:51820",
		Listen:         "127.0.0.1:1080",
		LocalAddresses: []string{"10.0.0.2/32"},
	}
}

func TestValidateConfigRequiresCredentials(t *testing.T) {
	tests := []struct {
		name    string
		user    string
		pass    string
		wantErr bool
	}{
		{name: "both set", user: "alice-user-7", pass: "pass-secret-9", wantErr: false},
		{name: "empty username", user: "", pass: "pass-secret-9", wantErr: true},
		{name: "empty password", user: "alice-user-7", pass: "", wantErr: true},
		{name: "both empty", user: "", pass: "", wantErr: true},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := validBaseConfig()
			cfg.Username = tt.user
			cfg.Password = tt.pass
			err := validateConfig(&cfg)
			if tt.wantErr && err == nil {
				t.Fatal("expected error, got nil")
			}
			if !tt.wantErr && err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if err != nil && (strings.Contains(err.Error(), "alice-user-7") || strings.Contains(err.Error(), "pass-secret-9")) {
				t.Fatalf("error echoes credentials: %v", err)
			}
		})
	}
}

func TestValidateConfigDNS(t *testing.T) {
	base := validBaseConfig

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
