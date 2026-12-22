package ad

import (
	"log"

	"github.com/hashicorp/terraform/helper/schema"
	"github.com/hashicorp/terraform/terraform"
)

func Provider() terraform.ResourceProvider {
	return &schema.Provider{
		Schema: map[string]*schema.Schema{

			"domain": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The Domain in which AD Server resides",
				DefaultFunc: schema.EnvDefaultFunc("AD_DOMAIN", nil),
			},

			"ip": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The IP of the AD Server",
				DefaultFunc: schema.EnvDefaultFunc("AD_IP", nil),
			},

			"url": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "The LDAP URL of the AD Server",
				DefaultFunc: schema.EnvDefaultFunc("AD_URL", nil),
			},

			"port": {
				Type:        schema.TypeInt,
				Optional:    true,
				Description: "The port of the AD Server. Defaults to 389 for simple transport security and 636 for ssl",
				DefaultFunc: schema.EnvDefaultFunc("AD_PORT", nil),
			},

			"transport_security": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "How to protect the connection to the AD Server: simple (plain LDAP), ssl (LDAPS) or start_tls (LDAP with StartTLS). Defaults to simple",
				DefaultFunc: schema.EnvDefaultFunc("AD_TRANSPORT_SECURITY", nil),
			},

			"ca_cert": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "PEM encoded CA certificate bundle used to verify the AD Server certificate",
				DefaultFunc: schema.EnvDefaultFunc("AD_CA_CERT", nil),
			},

			"tls_server_name": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Server name the AD Server certificate is verified against. Defaults to the host from the URL or ip",
				DefaultFunc: schema.EnvDefaultFunc("AD_TLS_SERVER_NAME", nil),
			},

			"tls_min_version": {
				Type:        schema.TypeString,
				Optional:    true,
				Description: "Minimum TLS version to negotiate: 1.0, 1.1, 1.2 or 1.3. Defaults to 1.2",
				DefaultFunc: schema.EnvDefaultFunc("AD_TLS_MIN_VERSION", nil),
			},

			"tls_insecure_skip_verify": {
				Type:        schema.TypeBool,
				Optional:    true,
				Description: "Skip verification of the AD Server certificate. Not recommended for production",
				DefaultFunc: schema.EnvDefaultFunc("AD_TLS_INSECURE_SKIP_VERIFY", nil),
			},

			"user": {
				Type:        schema.TypeString,
				Required:    true,
				Description: "The user name of the AD Server",
				DefaultFunc: schema.EnvDefaultFunc("AD_USER", nil),
			},

			"password": {
				Type:        schema.TypeString,
				Required:    true,
				Sensitive:   true,
				Description: "The user password of the AD Server",
				DefaultFunc: schema.EnvDefaultFunc("AD_PASSWORD", nil),
			},
		},

		ResourcesMap: map[string]*schema.Resource{
			"ad_computer":            resourceComputer(),
			"ad_organizational_unit": resourceOU(),
			"ad_computer_to_ou":      resourceComputerToOU(),
			"ad_group_to_ou":         resourceGroupToOU(),
			"ad_add_to_group":        resourceAddToGroup(),
			"ad_user":                resourceUser(),
		},

		ConfigureFunc: providerConfigure,
	}
}

func providerConfigure(d *schema.ResourceData) (interface{}, error) {

	config := Config{
		Domain:                d.Get("domain").(string),
		IP:                    d.Get("ip").(string),
		URL:                   d.Get("url").(string),
		Port:                  d.Get("port").(int),
		Username:              d.Get("user").(string),
		Password:              d.Get("password").(string),
		TransportSecurity:     d.Get("transport_security").(string),
		CACert:                d.Get("ca_cert").(string),
		TLSServerName:         d.Get("tls_server_name").(string),
		TLSMinVersion:         d.Get("tls_min_version").(string),
		TLSInsecureSkipVerify: d.Get("tls_insecure_skip_verify").(bool),
	}
	log.Printf("[DEBUG] Connecting to AD")
	return config.Client()
}
