package inventory

import "testing"

func TestApacheIncludePaths(t *testing.T) {
	// The Include lines of the httpd.conf that ships with macOS, once SSL has
	// been switched on by uncommenting httpd-ssl.conf.
	config := `ServerRoot "/usr"
#Include /private/etc/apache2/extra/httpd-mpm.conf
Include /private/etc/apache2/extra/httpd-autoindex.conf
  Include "/private/etc/apache2/extra/httpd-ssl.conf"   # switched on
#Include /private/etc/apache2/extra/httpd-vhosts.conf
IncludeOptional /private/etc/apache2/sites/*.conf
include /private/etc/apache2/other/*.conf
Include conf/relative.conf
`

	assertStringSlice(t, apacheIncludePaths(config), []string{
		"/private/etc/apache2/extra/httpd-autoindex.conf",
		"/private/etc/apache2/extra/httpd-ssl.conf",
		"/private/etc/apache2/sites/*.conf",
		"/private/etc/apache2/other/*.conf",
	})
}

func TestApacheIncludePathsNone(t *testing.T) {
	assertStringSlice(t, apacheIncludePaths("ServerName example.com\n# Include /etc/x.conf\n"), []string{})
}
