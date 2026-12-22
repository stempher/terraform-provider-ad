package ad

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"log"
	"net"
	"net/url"
	"strconv"
	"strings"

	"github.com/go-ldap/ldap/v3"
)

// Transport security protocols supported by the provider.
const (
	transportSecuritySimple   = "simple"
	transportSecuritySSL      = "ssl"
	transportSecurityStartTLS = "start_tls"

	defaultLDAPPort  = 389
	defaultLDAPSPort = 636
)

type Config struct {
	Domain   string
	IP       string
	URL      string
	Port     int
	Username string
	Password string

	TransportSecurity     string
	TLSServerName         string
	TLSMinVersion         string
	TLSInsecureSkipVerify bool
	CACert                string
}

// Client() returns a connection for accessing AD services.
func (c *Config) Client() (*ldap.Conn, error) {
	var username string
	var ldapURL string
	username = c.Username + "@" + c.Domain

	// stay downwards compatible
	ldapURL, transport, err := c.connectionURL()
	if err != nil {
		return nil, err
	}

	tlsConfig, err := c.tlsConfig(ldapURL)
	if err != nil {
		return nil, err
	}

	adConn, err := clientConnect(ldapURL, username, c.Password, transport == transportSecurityStartTLS, tlsConfig)

	if err != nil {
		return nil, fmt.Errorf("Error while trying to connect active directory server, Check server IP address, username or password: %s", err)
	}
	log.Printf("[DEBUG] AD connection successful for user: %s", c.Username)
	return adConn, nil
}

// connectionURL builds the LDAP URL to dial and reports which transport
// security protocol to use with it.
func (c *Config) connectionURL() (string, string, error) {
	transport := strings.ToLower(strings.TrimSpace(c.TransportSecurity))
	if transport == "" {
		transport = transportSecuritySimple
	}

	switch transport {
	case transportSecuritySimple, transportSecuritySSL, transportSecurityStartTLS:
	default:
		return "", "", fmt.Errorf("Unknown transport_security %q, expected one of: simple, ssl, start_tls, check provider configuration", c.TransportSecurity)
	}

	// stay downwards compatible: an explicit URL is used as-is, the scheme it
	// carries decides whether TLS is used
	if c.URL != "" {
		if err := validateTransportURL(transport, c.URL); err != nil {
			return "", "", err
		}
		return c.URL, transport, nil
	}

	if c.IP == "" {
		return "", "", fmt.Errorf("Need either an IP or LDAP URL to connect to AD, check provider configuration")
	}

	scheme := "ldap"
	defaultPort := defaultLDAPPort
	if transport == transportSecuritySSL {
		scheme = "ldaps"
		defaultPort = defaultLDAPSPort
	}

	port := c.Port
	if port == 0 {
		port = defaultPort
	}

	return fmt.Sprintf("%s://%s", scheme, net.JoinHostPort(c.IP, strconv.Itoa(port))), transport, nil
}

// validateTransportURL guards against silently mismatched combinations of an
// explicit URL and transport_security.
func validateTransportURL(transport string, ldapURL string) error {
	isLDAPS := strings.HasPrefix(strings.ToLower(ldapURL), "ldaps://")

	switch transport {
	case transportSecuritySSL:
		if !isLDAPS {
			return fmt.Errorf("transport_security %q requires an ldaps:// URL, got %q, check provider configuration", transport, ldapURL)
		}
	case transportSecurityStartTLS:
		if isLDAPS {
			return fmt.Errorf("transport_security %q cannot be used with an ldaps:// URL %q, StartTLS only upgrades plain ldap:// connections, check provider configuration", transport, ldapURL)
		}
	}
	return nil
}

func (c *Config) tlsConfig(ldapURL string) (*tls.Config, error) {
	minVersion, err := parseTLSMinVersion(c.TLSMinVersion)
	if err != nil {
		return nil, err
	}

	tlsConfig := &tls.Config{
		MinVersion:         minVersion,
		InsecureSkipVerify: c.TLSInsecureSkipVerify,
	}

	// certificates issued by an AD CS normally carry the DC FQDN, so when
	// connecting by IP or by SNI-less URL the server name can be set explicitly
	if c.TLSServerName != "" {
		tlsConfig.ServerName = c.TLSServerName
	} else if parsed, err := url.Parse(ldapURL); err == nil {
		tlsConfig.ServerName = parsed.Hostname()
	}

	if c.CACert != "" {
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM([]byte(c.CACert)) {
			return nil, fmt.Errorf("Failed to parse ca_cert, expected a PEM encoded certificate bundle, check provider configuration")
		}
		tlsConfig.RootCAs = caCertPool
	}

	return tlsConfig, nil
}

func parseTLSMinVersion(version string) (uint16, error) {
	switch strings.TrimSpace(version) {
	case "":
		return tls.VersionTLS12, nil
	case "1.0":
		return tls.VersionTLS10, nil
	case "1.1":
		return tls.VersionTLS11, nil
	case "1.2":
		return tls.VersionTLS12, nil
	case "1.3":
		return tls.VersionTLS13, nil
	default:
		return 0, fmt.Errorf("Unknown tls_min_version %q, expected one of: 1.0, 1.1, 1.2, 1.3, check provider configuration", version)
	}
}

func clientConnect(ldapURL, username, password string, startTLS bool, tlsConfig *tls.Config) (*ldap.Conn, error) {
	adConn, err := ldap.DialURL(ldapURL, ldap.DialWithTLSConfig(tlsConfig))
	if err != nil {
		return nil, err
	}

	if startTLS {
		if err := adConn.StartTLS(tlsConfig); err != nil {
			adConn.Close()
			return nil, err
		}
	}

	err = adConn.Bind(username, password)
	if err != nil {
		adConn.Close()
		return nil, err
	}
	return adConn, nil
}
