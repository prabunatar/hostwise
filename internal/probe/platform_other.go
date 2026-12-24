//go:build !windows

package probe

import "errors"

func trustedDirs() []string {
	return []string{
		"/usr/bin", "/bin", "/usr/sbin", "/sbin",
		"/usr/libexec/ApplicationFirewall", // macOS firewall tool
		"/run/current-system/sw/bin",       // NixOS
	}
}

func readRegistry(string, string) (string, error) {
	return "", errors.New("the registry only exists on windows")
}
