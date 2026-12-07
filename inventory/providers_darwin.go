//go:build darwin

package inventory

func getProviders() []Provider {
	return []Provider{
		NginxProvider{},
		ApacheProvider{},
		HaproxyProvider{},
	}
}
