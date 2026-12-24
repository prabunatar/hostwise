//go:build !windows

package main

import (
	"io"
	"os"
)

// supportsColor is true when the output is a screen, not a file or another program.
func supportsColor(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	info, err := f.Stat()
	return err == nil && info.Mode()&os.ModeCharDevice != 0
}
