package probe

import (
	"errors"
	"fmt"
	"io/fs"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strings"

	"github.com/prabunatar/hostwise/internal/check"
)

// Fact is one item on the menu that check files can choose from. This file is
// the only place that decides which programs Hostwise may run, so any change
// here deserves a careful review.
type Fact struct {
	OS          string // "" means it works on more than one system
	Description string
	read        func(*System) (string, error)
}

// Facts is the menu. Each fact returns a short, predictable word such as "on"
// or "off". Output we do not recognise is an error, which becomes UNKNOWN.
var Facts = map[string]Fact{
	"macos.filevault": {"macos", "Disk encryption: on or off", func(s *System) (string, error) {
		return s.phrase(phrases{"FileVault is On": "on", "FileVault is Off": "off"}, "fdesetup", "status")
	}},
	"macos.firewall": {"macos", "Built-in firewall: on or off", func(s *System) (string, error) {
		return s.phrase(phrases{"State = 0": "off", "State = 1": "on", "State = 2": "on"},
			"socketfilterfw", "--getglobalstate")
	}},
	"macos.sip": {"macos", "System Integrity Protection: on or off", func(s *System) (string, error) {
		return s.phrase(phrases{"status: enabled": "on", "status: disabled": "off"}, "csrutil", "status")
	}},
	"macos.gatekeeper": {"macos", "Checks on downloaded apps: on or off", func(s *System) (string, error) {
		return s.phrase(phrases{"assessments enabled": "on", "assessments disabled": "off"}, "spctl", "--status")
	}},
	"macos.remote_login": {"macos", "Remote login over SSH: on or off", macRemoteLogin},
	"macos.security_updates": {"macos", "Automatic security updates: on or off", func(s *System) (string, error) {
		return s.macUpdateSetting("CriticalUpdateInstall")
	}},
	"macos.system_updates": {"macos", "Automatic macOS updates: on or off", func(s *System) (string, error) {
		return s.macUpdateSetting("AutomaticallyInstallMacOSUpdates")
	}},
	"linux.root_encryption": {"linux", "Encryption of the main disk: on or off", linuxRootEncryption},
	"linux.secure_boot":     {"linux", "Secure Boot: on or off", linuxSecureBoot},
	"windows.bitlocker":     {"windows", "Encryption of the main disk: on, off, encrypting, decrypting, suspended or locked", windowsBitLocker},
	"ssh.root_login":        {"", "SSH server PermitRootLogin setting, for example yes or no (macos and linux)", sshRootLogin},
}

// FactOS maps each fact name to its operating system, for checking YAML files.
func FactOS() map[string]string {
	m := map[string]string{}
	for name, f := range Facts {
		m[name] = f.OS
	}
	return m
}

// Fact looks up one item from the menu.
func (s *System) Fact(name string) (string, error) {
	f, ok := Facts[name]
	if !ok {
		return "", fmt.Errorf("fact %q does not exist", name)
	}
	return f.read(s)
}

// FirewallRules returns the Linux firewall rules as JSON. Linux only shows them
// to an administrator.
func (s *System) FirewallRules() (string, error) {
	out, err := s.run("nft", "-j", "list", "ruleset")
	if err != nil {
		return "", err
	}
	if strings.Contains(out.stderr, "Operation not permitted") {
		return "", errors.New("only an administrator can read them (try again with sudo)")
	}
	if out.exitCode != 0 {
		return "", errors.New("nft could not list them")
	}
	return out.stdout, nil
}

// IPTablesRules lists firewall rules the iptables way. The "-save" programs only
// print rules, despite their name. They do not save or change anything.
func (s *System) IPTablesRules(ipv6, legacy bool) (string, error) {
	name := "iptables"
	if ipv6 {
		name = "ip6tables"
	}
	if legacy {
		name += "-legacy-save"
	} else {
		name += "-nft-save"
	}
	out, err := s.run(name)
	if err != nil {
		return "", err
	}
	if out.exitCode != 0 {
		return "", errors.New(name + " could not list the rules")
	}
	return out.stdout, nil
}

// Addresses lists the addresses that others can reach this computer at. It
// leaves out "loopback", which a computer uses to talk to itself.
func (s *System) Addresses() ([]netip.Addr, error) {
	list, err := net.InterfaceAddrs()
	if err != nil {
		return nil, err
	}
	addresses := []netip.Addr{}
	for _, a := range list {
		p, err := netip.ParsePrefix(a.String())
		if err != nil {
			return nil, err
		}
		if own := p.Addr().Unmap(); !own.IsLoopback() {
			addresses = append(addresses, own)
		}
	}
	return addresses, nil
}

type phrases map[string]string

// phrase runs a program and translates a known phrase in its output to a word.
func (s *System) phrase(known phrases, name string, args ...string) (string, error) {
	out, err := s.run(name, args...)
	if err != nil {
		return "", err
	}
	answer := ""
	for text, word := range known {
		if strings.Contains(out.stdout+"\n"+out.stderr, text) {
			if answer != "" && answer != word {
				return "", fmt.Errorf("%s gave a contradictory answer", name)
			}
			answer = word
		}
	}
	if answer == "" {
		return "", fmt.Errorf("%s gave an answer Hostwise does not recognise", name)
	}
	return answer, nil
}

func macRemoteLogin(s *System) (string, error) {
	out, err := s.run("launchctl", "print", "system/com.openssh.sshd")
	if err != nil {
		return "", err
	}
	if out.exitCode == 0 {
		return "on", nil
	}
	if strings.Contains(out.stdout+out.stderr, "Could not find service") {
		return "off", nil
	}
	return "", errors.New("launchctl gave an answer Hostwise does not recognise")
}

func (s *System) macUpdateSetting(key string) (string, error) {
	out, err := s.run("defaults", "read", "/Library/Preferences/com.apple.SoftwareUpdate", key)
	if err != nil {
		return "", err
	}
	switch strings.TrimSpace(out.stdout) {
	case "1":
		return "on", nil
	case "0":
		return "off", nil
	}
	return "", check.ErrMissing
}

// linuxRootEncryption finds the disk that holds "/" and looks for an
// encryption layer ("crypt") anywhere underneath it.
func linuxRootEncryption(s *System) (string, error) {
	out, err := s.run("findmnt", "-no", "SOURCE", "/")
	if err != nil {
		return "", err
	}
	device, _, _ := strings.Cut(strings.TrimSpace(out.stdout), "[") // btrfs adds [/subvolume]
	if !strings.HasPrefix(device, "/dev/") {
		return "", errors.New("the main filesystem is not on an ordinary disk")
	}
	out, err = s.run("lsblk", "-rsno", "TYPE", device)
	if err != nil {
		return "", err
	}
	layers := strings.Fields(out.stdout)
	if out.exitCode != 0 || len(layers) == 0 {
		return "", errors.New("lsblk could not describe the main disk")
	}
	for _, layer := range layers {
		if layer == "crypt" {
			return "on", nil
		}
	}
	return "off", nil
}

// linuxSecureBoot reads the setting the computer's firmware shares with Linux.
// The file is 4 bytes of attributes followed by one byte: 1 on, 0 off.
func linuxSecureBoot(s *System) (string, error) {
	data, err := s.File("/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c")
	if errors.Is(err, check.ErrMissing) {
		return "", errors.New("the firmware does not report Secure Boot")
	}
	if err != nil {
		return "", err
	}
	if len(data) == 5 && data[4] == 1 {
		return "on", nil
	}
	if len(data) == 5 && data[4] == 0 {
		return "off", nil
	}
	return "", errors.New("the firmware gave an answer Hostwise does not recognise")
}

// windowsBitLocker asks Windows for the same status File Explorer uses for the
// padlock icon. Unlike manage-bde, it does not need admin rights.
func windowsBitLocker(s *System) (string, error) {
	const script = `(New-Object -ComObject Shell.Application).NameSpace($env:SystemDrive).Self.ExtendedProperty('System.Volume.BitLockerProtection')`
	out, err := s.run("powershell.exe", "-NoProfile", "-NonInteractive", "-Command", script)
	if err != nil {
		return "", err
	}
	states := map[string]string{
		"1": "on", "2": "off", "3": "encrypting", "4": "decrypting", "5": "suspended", "6": "locked",
	}
	if state, ok := states[strings.TrimSpace(out.stdout)]; ok {
		return state, nil
	}
	return "", errors.New("windows did not report a BitLocker status")
}

// sshRootLogin finds PermitRootLogin the way the SSH server does: the first
// value wins, and Include lines pull in other files at that exact spot.
func sshRootLogin(s *System) (string, error) {
	for _, path := range []string{"/etc/ssh/sshd_config", "/usr/etc/ssh/sshd_config"} {
		value, err := s.sshSetting(path, "permitrootlogin", 0)
		if errors.Is(err, check.ErrMissing) {
			continue
		}
		if err != nil {
			return "", err
		}
		if value == "" {
			value = "prohibit-password" // the default in OpenSSH since version 7.0
		}
		return value, nil
	}
	return "", check.ErrNotApplicable // no SSH server is installed
}

func (s *System) sshSetting(path, want string, depth int) (string, error) {
	if depth > 16 {
		return "", errors.New("too many nested Include lines")
	}
	data, err := s.File(path)
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(data, "\n") {
		line, _, _ = strings.Cut(line, "#")
		// "Key value", "Key=value" and "Key = value" are all allowed.
		words := strings.Fields(strings.Replace(line, "=", " ", 1))
		if len(words) == 0 {
			continue
		}
		key := strings.ToLower(words[0])
		if key == "match" {
			return "", nil // from here on, settings only apply to some connections
		}
		if len(words) < 2 {
			continue
		}
		if key == want {
			return strings.ToLower(strings.Trim(words[1], `"`)), nil
		}
		if key != "include" {
			continue
		}
		for _, pattern := range words[1:] {
			value, err := s.sshInclude(strings.Trim(pattern, `"`), want, depth)
			if err != nil || value != "" {
				return value, err
			}
		}
	}
	return "", nil
}

func (s *System) sshInclude(pattern, want string, depth int) (string, error) {
	if !filepath.IsAbs(pattern) {
		pattern = filepath.Join("/etc/ssh", pattern)
	}
	// Glob silently skips a folder it may not open. That could hide a setting,
	// so check that the folder is readable first.
	if _, err := os.ReadDir(filepath.Join(s.root, filepath.Dir(pattern))); errors.Is(err, fs.ErrPermission) {
		return "", errors.New("permission denied for " + filepath.Dir(pattern))
	}
	files, err := filepath.Glob(filepath.Join(s.root, pattern))
	if err != nil {
		return "", err
	}
	for _, file := range files {
		value, err := s.sshSetting(strings.TrimPrefix(file, s.root), want, depth+1)
		if err != nil || value != "" {
			return value, err
		}
	}
	return "", nil
}
