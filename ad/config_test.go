package ad

import (
	"strings"
	"testing"
)

func TestConfigConnectionURL(t *testing.T) {
	cases := []struct {
		name        string
		config      Config
		wantURL     string
		wantService string
		wantErr     string
	}{
		{
			name:        "ip only stays plain ldap on 389",
			config:      Config{IP: "10.0.0.1"},
			wantURL:     "ldap://10.0.0.1:389",
			wantService: transportSecuritySimple,
		},
		{
			name:        "ip with ssl uses ldaps on 636",
			config:      Config{IP: "10.0.0.1", TransportSecurity: "ssl"},
			wantURL:     "ldaps://10.0.0.1:636",
			wantService: transportSecuritySSL,
		},
		{
			name:        "ip with ssl and custom port",
			config:      Config{IP: "dc.example.com", Port: 6360, TransportSecurity: "SSL"},
			wantURL:     "ldaps://dc.example.com:6360",
			wantService: transportSecuritySSL,
		},
		{
			name:        "ip with start_tls keeps plain scheme",
			config:      Config{IP: "10.0.0.1", TransportSecurity: "start_tls"},
			wantURL:     "ldap://10.0.0.1:389",
			wantService: transportSecurityStartTLS,
		},
		{
			name:        "explicit url wins over ip",
			config:      Config{IP: "10.0.0.1", URL: "ldap://dc.example.com:1389"},
			wantURL:     "ldap://dc.example.com:1389",
			wantService: transportSecuritySimple,
		},
		{
			name:        "explicit ldaps url with ssl",
			config:      Config{URL: "ldaps://dc.example.com:636", TransportSecurity: "ssl"},
			wantURL:     "ldaps://dc.example.com:636",
			wantService: transportSecuritySSL,
		},
		{
			name:    "ssl rejects plain url",
			config:  Config{URL: "ldap://dc.example.com:389", TransportSecurity: "ssl"},
			wantErr: "requires an ldaps:// URL",
		},
		{
			name:    "start_tls rejects ldaps url",
			config:  Config{URL: "ldaps://dc.example.com:636", TransportSecurity: "start_tls"},
			wantErr: "cannot be used with an ldaps:// URL",
		},
		{
			name:    "unknown transport security",
			config:  Config{IP: "10.0.0.1", TransportSecurity: "tls"},
			wantErr: "Unknown transport_security",
		},
		{
			name:    "no ip and no url",
			config:  Config{},
			wantErr: "Need either an IP or LDAP URL",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			gotURL, gotService, err := tc.config.connectionURL()
			if tc.wantErr != "" {
				if err == nil || !strings.Contains(err.Error(), tc.wantErr) {
					t.Fatalf("expected error containing %q, got %v", tc.wantErr, err)
				}
				return
			}
			if err != nil {
				t.Fatalf("unexpected error: %s", err)
			}
			if gotURL != tc.wantURL {
				t.Errorf("url: got %q, want %q", gotURL, tc.wantURL)
			}
			if gotService != tc.wantService {
				t.Errorf("transport: got %q, want %q", gotService, tc.wantService)
			}
		})
	}
}

func TestConfigTLSConfig(t *testing.T) {
	t.Run("defaults", func(t *testing.T) {
		c := Config{IP: "10.0.0.1", TransportSecurity: "ssl"}
		tlsConfig, err := c.tlsConfig("ldaps://10.0.0.1:636")
		if err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		if tlsConfig.ServerName != "10.0.0.1" {
			t.Errorf("server name: got %q, want %q", tlsConfig.ServerName, "10.0.0.1")
		}
		if tlsConfig.MinVersion != 0x0303 { // TLS 1.2
			t.Errorf("min version: got %d, want TLS 1.2", tlsConfig.MinVersion)
		}
		if tlsConfig.InsecureSkipVerify {
			t.Error("InsecureSkipVerify should default to false")
		}
	})

	t.Run("explicit server name and skip verify", func(t *testing.T) {
		c := Config{TLSServerName: "dc.example.com", TLSInsecureSkipVerify: true}
		tlsConfig, err := c.tlsConfig("ldaps://10.0.0.1:636")
		if err != nil {
			t.Fatalf("unexpected error: %s", err)
		}
		if tlsConfig.ServerName != "dc.example.com" {
			t.Errorf("server name: got %q, want %q", tlsConfig.ServerName, "dc.example.com")
		}
		if !tlsConfig.InsecureSkipVerify {
			t.Error("InsecureSkipVerify should be true")
		}
	})

	t.Run("ca cert", func(t *testing.T) {
		c := Config{CACert: "not a certificate"}
		if _, err := c.tlsConfig("ldaps://dc.example.com:636"); err == nil || !strings.Contains(err.Error(), "ca_cert") {
			t.Fatalf("expected ca_cert parse error, got %v", err)
		}
	})

	t.Run("bad min version", func(t *testing.T) {
		c := Config{TLSMinVersion: "1.4"}
		if _, err := c.tlsConfig("ldaps://dc.example.com:636"); err == nil || !strings.Contains(err.Error(), "tls_min_version") {
			t.Fatalf("expected tls_min_version error, got %v", err)
		}
	})
}
