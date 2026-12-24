package probe

import (
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/registry"

	"github.com/prabunatar/hostwise/internal/check"
)

func trustedDirs() []string {
	// Ask Windows itself where System32 is. An environment variable could be faked.
	dir, err := windows.GetSystemDirectory()
	if err != nil {
		return nil
	}
	return []string{dir, filepath.Join(dir, "WindowsPowerShell", "v1.0")}
}

func readRegistry(key, value string) (string, error) {
	hive, sub, _ := strings.Cut(key, `\`)
	root := registry.LOCAL_MACHINE
	if hive == "HKCU" {
		root = registry.CURRENT_USER
	}
	k, err := registry.OpenKey(root, sub, registry.QUERY_VALUE|registry.WOW64_64KEY)
	if err != nil {
		return "", registryError(err)
	}
	defer k.Close()

	_, kind, err := k.GetValue(value, nil)
	if err != nil {
		return "", registryError(err)
	}
	switch kind {
	case registry.DWORD, registry.QWORD:
		n, _, err := k.GetIntegerValue(value)
		if err != nil {
			return "", registryError(err)
		}
		return strconv.FormatUint(n, 10), nil
	case registry.SZ, registry.EXPAND_SZ:
		s, _, err := k.GetStringValue(value)
		if err != nil {
			return "", registryError(err)
		}
		return s, nil
	}
	return "", fmt.Errorf("unsupported registry value type %d", kind)
}

func registryError(err error) error {
	switch {
	case errors.Is(err, registry.ErrNotExist):
		return check.ErrMissing
	case errors.Is(err, fs.ErrPermission):
		return errors.New("permission denied")
	}
	return err
}
