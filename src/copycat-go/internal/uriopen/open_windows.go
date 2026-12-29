//go:build windows

package uriopen

import (
	"fmt"
	"unsafe"

	"golang.org/x/sys/windows"
)

const swShowNormal = 1

var (
	modShell32        = windows.NewLazySystemDLL("shell32.dll")
	procShellExecuteW = modShell32.NewProc("ShellExecuteW")
)

// Open launches uri directly via Windows ShellExecuteW without invoking cmd.exe.
func Open(uri string) error {
	if _, err := ValidateScheme(uri); err != nil {
		return err
	}

	verbPtr, err := windows.UTF16PtrFromString("open")
	if err != nil {
		return err
	}
	uriPtr, err := windows.UTF16PtrFromString(uri)
	if err != nil {
		return err
	}

	r1, _, callErr := procShellExecuteW.Call(
		0,
		uintptr(unsafe.Pointer(verbPtr)),
		uintptr(unsafe.Pointer(uriPtr)),
		0,
		0,
		uintptr(swShowNormal),
	)
	if r1 <= 32 {
		return fmt.Errorf("ShellExecuteW failed (code %d): %w", r1, callErr)
	}
	return nil
}
