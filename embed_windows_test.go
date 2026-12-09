//go:build 386 || amd64

package windivert

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"testing"
)

func TestStagedFilesAreTheMirroredFilesOfThisPort(t *testing.T) {
	dir, ok := map[string]string{"386": "x86", "amd64": "x64"}[runtime.GOARCH]
	if !ok {
		t.Fatalf("no release directory for GOARCH %s", runtime.GOARCH)
	}
	entries, err := os.ReadDir(filepath.Join("embedded", dir))
	if err != nil {
		t.Fatal(err)
	}
	var want, got []string
	for _, e := range entries {
		want = append(want, e.Name())
	}
	for _, f := range stagedFiles {
		got = append(got, f.name)
		mirrored, err := os.ReadFile(filepath.Join("embedded", dir, f.name))
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(f.data, mirrored) {
			t.Errorf("%s is %d bytes that differ from the %d of embedded/%s/%s", f.name, len(f.data), len(mirrored), dir, f.name)
		}
	}
	// The DLL is the file that is loaded, and takes every driver of its directory along.
	if len(got) == 0 || got[0] != "WinDivert.dll" || !bytes.Equal(stagedFiles[0].data, dll) {
		t.Errorf("staged files %q, want WinDivert.dll first", got)
	}
	slices.Sort(got)
	if !slices.Equal(got, want) {
		t.Errorf("staged files %q, want those of embedded/%s, %q", got, dir, want)
	}
}
