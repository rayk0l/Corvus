package filescan

import (
	"fmt"
	"syscall"
	"unsafe"
)

const driveFixed = 3

var getDriveTypeW = syscall.NewLazyDLL("kernel32.dll").NewProc("GetDriveTypeW")

// LocalFixedRoots includes drive-letter roots reported as fixed by Windows.
// Network, removable, optical and unknown drive types are excluded.
func LocalFixedRoots() []string {
	roots, _ := WindowsDriveRoots()
	return roots
}

func WindowsDriveRoots() ([]string, map[string]int) {
	return classifyDriveRoots(func(root string) uintptr {
		ptr, err := syscall.UTF16PtrFromString(root)
		if err != nil {
			return 0
		}
		kind, _, _ := getDriveTypeW.Call(uintptr(unsafe.Pointer(ptr)))
		return kind
	})
}

func classifyDriveRoots(getType func(string) uintptr) ([]string, map[string]int) {
	var roots []string
	excluded := map[string]int{}
	for letter := 'A'; letter <= 'Z'; letter++ {
		root := fmt.Sprintf("%c:\\", letter)
		switch getType(root) {
		case driveFixed:
			roots = append(roots, root)
		case 2:
			excluded["removable"]++
		case 4:
			excluded["network"]++
		case 5:
			excluded["optical"]++
		case 6:
			excluded["ramdisk"]++
		}
	}
	return roots, excluded
}
