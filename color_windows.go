package main

import (
	"io"
	"os"

	"golang.org/x/sys/windows"
)

// supportsColor is true when the output is a Windows console that accepts color
// codes. Older consoles need that turned on first.
func supportsColor(w io.Writer) bool {
	f, ok := w.(*os.File)
	if !ok {
		return false
	}
	handle := windows.Handle(f.Fd())
	var mode uint32
	if windows.GetConsoleMode(handle, &mode) != nil {
		return false
	}
	return windows.SetConsoleMode(handle, mode|windows.ENABLE_VIRTUAL_TERMINAL_PROCESSING) == nil
}
