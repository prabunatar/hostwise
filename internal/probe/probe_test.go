package probe

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/prabunatar/hostwise/internal/check"
)

// pretend builds a System whose programs give prepared answers.
func pretend(answers map[string]output) *System {
	return &System{run: func(name string, args ...string) (output, error) {
		if out, ok := answers[name]; ok {
			return out, nil
		}
		return output{}, errors.New(name + " was not found on this computer")
	}}
}

func TestFactsFromPrograms(t *testing.T) {
	tests := []struct {
		name, fact string
		answers    map[string]output
		want       string // "" means an error is expected
	}{
		{"filevault on", "macos.filevault", map[string]output{"fdesetup": {stdout: "FileVault is On.\n"}}, "on"},
		{"filevault off", "macos.filevault", map[string]output{"fdesetup": {stdout: "FileVault is Off.\n"}}, "off"},
		{"filevault strange answer", "macos.filevault", map[string]output{"fdesetup": {stdout: "???"}}, ""},
		{"program is missing", "macos.filevault", nil, ""},
		{"firewall off", "macos.firewall", map[string]output{"socketfilterfw": {stdout: "Firewall is disabled. (State = 0)"}}, "off"},
		{"firewall blocks everything", "macos.firewall", map[string]output{"socketfilterfw": {stdout: "(State = 2)"}}, "on"},
		{"sip custom configuration", "macos.sip", map[string]output{"csrutil": {stdout: "status: unknown (Custom Configuration)."}}, ""},
		{"gatekeeper off", "macos.gatekeeper", map[string]output{"spctl": {stdout: "assessments disabled", exitCode: 1}}, "off"},
		{"mac remote login off", "macos.remote_login", map[string]output{"launchctl": {stderr: `Could not find service "com.openssh.sshd"`, exitCode: 113}}, "off"},
		{"mac remote login on", "macos.remote_login", map[string]output{"launchctl": {stdout: "system/com.openssh.sshd = {"}}, "on"},
		{"mac remote login error", "macos.remote_login", map[string]output{"launchctl": {stderr: "denied", exitCode: 1}}, ""},
		{"mac updates not set", "macos.security_updates", map[string]output{"defaults": {stderr: "does not exist", exitCode: 1}}, ""},
		{"bitlocker on", "windows.bitlocker", map[string]output{"powershell.exe": {stdout: "1\r\n"}}, "on"},
		{"bitlocker suspended", "windows.bitlocker", map[string]output{"powershell.exe": {stdout: "5\r\n"}}, "suspended"},
		{"bitlocker no answer", "windows.bitlocker", map[string]output{"powershell.exe": {stdout: "\r\n"}}, ""},
		{"linux encrypted under lvm", "linux.root_encryption", map[string]output{
			"findmnt": {stdout: "/dev/mapper/vg-root\n"}, "lsblk": {stdout: "lvm\ncrypt\npart\ndisk\n"}}, "on"},
		{"linux not encrypted", "linux.root_encryption", map[string]output{
			"findmnt": {stdout: "/dev/sda2[/@]\n"}, "lsblk": {stdout: "part\ndisk\n"}}, "off"},
		{"linux container", "linux.root_encryption", map[string]output{"findmnt": {stdout: "overlay\n"}}, ""},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := pretend(tt.answers).Fact(tt.fact)
			if got != tt.want || (err == nil) != (tt.want != "") {
				t.Errorf("got %q, error %v; want %q", got, err, tt.want)
			}
		})
	}
}

func TestService(t *testing.T) {
	for answer, want := range map[string]string{"active\n": "active", "inactive\n": "inactive", "failed\n": "inactive", "": ""} {
		got, err := pretend(map[string]output{"systemctl": {stdout: answer}}).Service("x")
		if got != want || (err == nil) != (want != "") {
			t.Errorf("answer %q: got %q, error %v; want %q", answer, got, err, want)
		}
	}
}

// folder creates a temporary copy of a few system files.
func folder(t *testing.T, files map[string]string) *System {
	t.Helper()
	root := t.TempDir()
	for name, data := range files {
		full := filepath.Join(root, name)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return &System{root: root}
}

func TestSSHRootLogin(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("this check reads macOS and Linux paths")
	}
	const main, extra = "/etc/ssh/sshd_config", "/etc/ssh/sshd_config.d/10-extra.conf"
	tests := []struct {
		name  string
		files map[string]string
		want  string
	}{
		{"not set uses the default", map[string]string{main: "Port 22\n"}, "prohibit-password"},
		{"comment is ignored", map[string]string{main: "#PermitRootLogin yes\n"}, "prohibit-password"},
		{"set to yes", map[string]string{main: "permitrootlogin YES # why\n"}, "yes"},
		{"equals sign", map[string]string{main: "PermitRootLogin=yes\n"}, "yes"},
		{"first value wins", map[string]string{main: "PermitRootLogin no\nPermitRootLogin yes\n"}, "no"},
		{"include comes first", map[string]string{main: "Include /etc/ssh/sshd_config.d/*.conf\nPermitRootLogin no\n", extra: "PermitRootLogin yes\n"}, "yes"},
		{"relative include", map[string]string{main: "Include sshd_config.d/*.conf\n", extra: "PermitRootLogin yes\n"}, "yes"},
		{"match block is skipped", map[string]string{main: "Match User bob\nPermitRootLogin yes\n"}, "prohibit-password"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := folder(t, tt.files).Fact("ssh.root_login")
			if err != nil || got != tt.want {
				t.Errorf("got %q, error %v; want %q", got, err, tt.want)
			}
		})
	}

	t.Run("no ssh server", func(t *testing.T) {
		if _, err := folder(t, nil).Fact("ssh.root_login"); !errors.Is(err, check.ErrNotApplicable) {
			t.Errorf("got %v", err)
		}
	})
	t.Run("file that includes itself", func(t *testing.T) {
		if _, err := folder(t, map[string]string{main: "Include " + main + "\n"}).Fact("ssh.root_login"); err == nil {
			t.Error("expected an error")
		}
	})
	t.Run("hidden folder is an error, not a pass", func(t *testing.T) {
		if os.Geteuid() == 0 {
			t.Skip("root can read everything")
		}
		s := folder(t, map[string]string{main: "Include /etc/ssh/sshd_config.d/*.conf\n", extra: "PermitRootLogin yes\n"})
		dir := filepath.Join(s.root, "/etc/ssh/sshd_config.d")
		if err := os.Chmod(dir, 0); err != nil {
			t.Fatal(err)
		}
		defer os.Chmod(dir, 0o755)
		if got, err := s.Fact("ssh.root_login"); err == nil {
			t.Errorf("got %q, want an error", got)
		}
	})
}

func TestSecureBoot(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("this check reads a Linux path")
	}
	const path = "/sys/firmware/efi/efivars/SecureBoot-8be4df61-93ca-11d2-aa0d-00e098032b8c"
	for data, want := range map[string]string{"\x06\x00\x00\x00\x01": "on", "\x06\x00\x00\x00\x00": "off", "odd": ""} {
		got, err := folder(t, map[string]string{path: data}).Fact("linux.secure_boot")
		if got != want || (err == nil) != (want != "") {
			t.Errorf("data %q: got %q, error %v; want %q", data, got, err, want)
		}
	}
}

func TestFileLimits(t *testing.T) {
	s := folder(t, map[string]string{"/big": strings.Repeat("x", maxFileSize+1), "/dir/file": ""})
	if _, err := s.File("/missing"); !errors.Is(err, check.ErrMissing) {
		t.Errorf("missing file: got %v", err)
	}
	if _, err := s.File("/big"); err == nil {
		t.Error("a very large file should be refused")
	}
	if _, err := s.File("/dir"); err == nil {
		t.Error("a folder should be refused")
	}
}

func TestProgramsOnPathAreIgnored(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "hostwise-fake"), []byte("#!/bin/sh\necho hacked\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	if _, err := runCommand("hostwise-fake"); err == nil {
		t.Error("a program outside the system folders was run")
	}
}

func TestAddresses(t *testing.T) {
	addresses, err := (&System{}).Addresses()
	if err != nil {
		t.Fatal(err)
	}
	for _, a := range addresses {
		if a.IsLoopback() || a.Is4In6() {
			t.Errorf("%s does not belong in the list", a)
		}
	}
	// This asks which of our addresses is used to talk to others. It sends nothing,
	// and the address after "udp" is one that is reserved for examples.
	conn, err := net.Dial("udp", "192.0.2.1:9")
	if err != nil {
		t.Skip("this computer is offline")
	}
	defer conn.Close()
	used := conn.LocalAddr().(*net.UDPAddr).AddrPort().Addr().Unmap()
	if !slices.Contains(addresses, used) {
		t.Errorf("%s is missing from the list", used)
	}
}
