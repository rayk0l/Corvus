package filescan

import (
	"reflect"
	"testing"
)

func TestFixedRootCandidatesExcludesOtherDriveTypes(t *testing.T) {
	got, exclusions := classifyDriveRoots(func(root string) uintptr {
		switch root {
		case `C:\`, `D:\`:
			return driveFixed
		case `E:\`:
			return 4 // network
		case `F:\`:
			return 2 // removable
		default:
			return 0
		}
	})
	if !reflect.DeepEqual(got, []string{`C:\`, `D:\`}) {
		t.Fatalf("roots=%v", got)
	}
	if exclusions["network"] != 1 || exclusions["removable"] != 1 {
		t.Fatalf("excluded=%v", exclusions)
	}
}
