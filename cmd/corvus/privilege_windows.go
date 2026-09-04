//go:build windows

package main

import "golang.org/x/sys/windows"

func privilegeLevel() string {
	if windows.GetCurrentProcessToken().IsElevated() {
		return "elevated"
	}
	return "standard"
}
