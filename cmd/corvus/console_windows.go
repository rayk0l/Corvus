package main

import (
	"os"
	"syscall"
	"unsafe"
)

var consoleKernel = syscall.NewLazyDLL("kernel32.dll")
var getConsoleMode = consoleKernel.NewProc("GetConsoleMode")
var setConsoleMode = consoleKernel.NewProc("SetConsoleMode")

func enableConsoleColor(f *os.File) bool {
	var mode uint32
	ok, _, _ := getConsoleMode.Call(f.Fd(), uintptr(unsafe.Pointer(&mode)))
	if ok == 0 {
		return false
	}
	const enableVirtualTerminalProcessing = 0x0004
	ok, _, _ = setConsoleMode.Call(f.Fd(), uintptr(mode|enableVirtualTerminalProcessing))
	return ok != 0
}
