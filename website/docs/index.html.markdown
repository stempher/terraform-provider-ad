---
layout: "ad"
page_title: "Provider: Active Directory"
sidebar_current: "docs-ad-index"
description: |-
  The Active Directory provider is used to interact with the resources supported by
  Active Directory. The provider needs to be configured with the proper credentials
  before it can be used.
---

# Active Directory Provider

The Active Directory provider is used to interact with the resources supported by
Active Directory.
The provider needs to be configured with the proper credentials before it can be used.

Use the navigation to the left to read about the available resources.

~> **NOTE:** The Active Directory Provider currently represents _initial support_
and therefore may undergo significant changes as the community improves it. This
provider at this time only supports adding Computer Resource

## Example Usage

```hcl
# Configure the Active Directory Provider
provider "ad" {
  domain         = var.ad_server_domain
  user           = var.ad_server_user
  password       = var.ad_server_password
  ip             = var.ad_server_ip
}
# Configure the Active Directory Provider over LDAPS (port 636)
provider "ad" {
  domain             = var.ad_server_domain
  user               = var.ad_server_user
  password           = var.ad_server_password
  url                = "ldaps://dc01.example.com:636"
  transport_security = "ssl"
  ca_cert            = file("ca-bundle.pem")
  tls_server_name    = "dc01.example.com"
}
# Add computer to Active Directory
resource "ad_computer" "foo" {
  domain        = var.ad_domain
  computer_name = "terraformSample"
  description   = "terraform sample server"
}
# Add computer to Organizational Unit of Active Directory
resource "ad_computer_to_ou" "bar" {
  ou_distinguished_name        = var.ad_ou_dn
  computer_name                = "terraformOuSample"
  description                  = "terraform sample server to OU"
}
# Add Organizational Unit to Active Directory
resource "ad_organizational_unit" "test" {
  ou_name       = "example-ou"
  domain        = "example.com"
}
```

## Argument Reference

The following arguments are used to configure the Active Directory Provider:

* `user` - (Required) This is the username for Active Directory Server operations. Can also
  be specified with the `AD_USER` environment variable.
* `password` - (Required) This is the password for Active Directory API operations. Can
  also be specified with the `AD_PASSWORD` environment variable.
* `ip` - (Required) This is the Active Directory server ip for Active Directory
  operations. Can also be specified with the `AD_SERVER` environment
  variable.
* `domain` - (Required) This is the domain of the Active Directory Server.
* `url` - (Optional) This is the LDAP URL of the Active Directory server, e.g.
  `ldaps://dc01.example.com:636`. Takes precedence over `ip` and `port`. Can
  also be specified with the `AD_URL` environment variable.
* `port` - (Optional) This is the port of the Active Directory server. Defaults
  to `389` for `simple` and `start_tls` transport security and `636` for `ssl`.
  Ignored when `url` is set. Can also be specified with the `AD_PORT`
  environment variable.
* `transport_security` - (Optional) How the connection to the Active Directory
  server is protected. One of `simple` (plain LDAP, the default), `ssl` (LDAPS,
  typically port 636) or `start_tls` (plain LDAP connection upgraded to TLS
  in-band, typically port 389). Can also be specified with the
  `AD_TRANSPORT_SECURITY` environment variable.
* `ca_cert` - (Optional) PEM encoded CA certificate bundle (for example the
  enterprise root CA of an AD CS deployment) used to verify the server
  certificate for `ssl` and `start_tls`. When empty, the system trust store is
  used. Can also be specified with the `AD_CA_CERT` environment variable.
* `tls_server_name` - (Optional) Server name the server
  certificate is verified against. Defaults to the host from `url` or `ip`, so
  set this when connecting by IP to a certificate issued for the DC FQDN. Can
  also be specified with the `AD_TLS_SERVER_NAME` environment variable.
* `tls_min_version` - (Optional) Minimum TLS version to negotiate. One of
  `1.0`, `1.1`, `1.2` (the default) or `1.3`. Can also be specified with the
  `AD_TLS_MIN_VERSION` environment variable.
* `tls_insecure_skip_verify` - (Optional) Skip verification of the server
  certificate entirely. Useful for self-signed domain controller certificates
  in test environments; not recommended for production. Defaults to `false`.
  Can also be specified with the `AD_TLS_INSECURE_SKIP_VERIFY` environment
  variable.

## Acceptance Tests

The Active Directory provider's acceptance tests require the above provider
configuration fields to be set using the documented environment variables.

In addition, the following environment variables are used in tests, and must be
set to valid values for your Active Directory environment:

* AD\_COMPUTER\_DOMAIN
* AD\_COMPUTER\_OU\_DISTINGUISHED\_NAME
* AD\_GROUP\_OU\_DISTINGUISHED\_NAME
* AD\_OU\_DOMAIN
  
Once all these variables are in place, the tests can be run like this:

```
make testacc TEST=./builtin/providers/ad
```
