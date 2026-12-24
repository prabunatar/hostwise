// Package probe looks things up on the real computer. It only ever reads.
package probe

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/prabunatar/hostwise/internal/check"
)

const (
	commandTimeout = 20 * time.Second
	maxFileSize    = 1 << 20 // 1 MiB
)

// System answers questions about the computer it runs on.
type System struct {
	// run starts a program. Tests replace it with a pretend one.
	run func(name string, args ...string) (output, error)
	// root is put in front of file paths. It is empty except in tests.
	root string
}

type output struct {
	stdout, stderr string
	exitCode       int
}

func New() *System { return &System{run: runCommand} }

var _ check.Prober = (*System)(nil)

// OSName is the name check files use for the current operating system.
func OSName() string {
	if runtime.GOOS == "darwin" {
		return "macos"
	}
	return runtime.GOOS
}

// File returns the contents of a small, regular file.
func (s *System) File(path string) (string, error) {
	full := filepath.Join(s.root, path)
	info, err := os.Stat(full)
	if err != nil {
		return "", fileError(err)
	}
	if !info.Mode().IsRegular() {
		return "", errors.New("not a regular file")
	}
	f, err := os.Open(full)
	if err != nil {
		return "", fileError(err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxFileSize+1))
	if err != nil {
		return "", fileError(err)
	}
	if len(data) > maxFileSize {
		return "", errors.New("file is too large")
	}
	return string(data), nil
}

func fileError(err error) error {
	switch {
	case errors.Is(err, fs.ErrNotExist):
		return check.ErrMissing
	case errors.Is(err, fs.ErrPermission):
		return errors.New("permission denied")
	}
	return err
}

// Service reports whether a Linux service is "active" or "inactive".
func (s *System) Service(name string) (string, error) {
	out, err := s.run("systemctl", "is-active", "--", name)
	if err != nil {
		return "", err
	}
	switch state := strings.TrimSpace(out.stdout); state {
	case "active", "activating", "reloading":
		return "active", nil
	case "inactive", "failed", "deactivating", "unknown":
		return "inactive", nil
	}
	return "", errors.New("systemd did not give an answer")
}

// Registry reads one Windows registry value.
func (s *System) Registry(key, value string) (string, error) {
	return readRegistry(key, value)
}

// runCommand runs a program from a fixed system folder. It does not search
// PATH, because someone could put a fake program of the same name there.
func runCommand(name string, args ...string) (output, error) {
	program := ""
	for _, dir := range trustedDirs() {
		candidate := filepath.Join(dir, name)
		if info, err := os.Stat(candidate); err == nil && !info.IsDir() {
			program = candidate
			break
		}
	}
	if program == "" {
		return output{}, fmt.Errorf("%s was not found on this computer", name)
	}

	ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, program, args...)
	cmd.WaitDelay = time.Second
	cmd.Env = append(os.Environ(), "LC_ALL=C") // ask for English output
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	err := cmd.Run()
	if ctx.Err() != nil {
		return output{}, fmt.Errorf("%s took too long", name)
	}
	// A non-zero exit code is a normal way for programs to say "no".
	var exit *exec.ExitError
	if err != nil && !errors.As(err, &exit) {
		return output{}, fmt.Errorf("could not run %s: %w", name, err)
	}
	return output{stdout.String(), stderr.String(), cmd.ProcessState.ExitCode()}, nil
}
