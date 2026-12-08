//go:build windows

package main

import "syscall"

// On Windows the console starts in an OEM code page (437/850), which garbles the accents of the
// Spanish messages, and cmd.exe does not interpret colors until virtual terminal mode is on.
// Both are set once at start. Failures are ignored: the program still works, only the look suffers.
func init() {
	k := syscall.NewLazyDLL("kernel32.dll")
	k.NewProc("SetConsoleOutputCP").Call(65001)
	k.NewProc("SetConsoleCP").Call(65001)
	getMode, setMode := k.NewProc("GetConsoleMode"), k.NewProc("SetConsoleMode")
	const enableVT = 0x0004 // ENABLE_VIRTUAL_TERMINAL_PROCESSING
	for _, h := range []syscall.Handle{syscall.Stdout, syscall.Stderr} {
		var mode uint32
		if r, _, _ := getMode.Call(uintptr(h), uintptr(unsafePointer(&mode))); r != 0 {
			setMode.Call(uintptr(h), uintptr(mode|enableVT))
		}
	}
}
