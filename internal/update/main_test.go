package main

import (
	"archive/zip"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"go/format"
	"io/fs"
	"maps"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ttRelease is the layout of a release zip from https://github.com/basil00/WinDivert/releases.
var ttRelease = map[string]string{
	"WinDivert-9.9.9-Z/LICENSE":             "license",
	"WinDivert-9.9.9-Z/README":              "readme",
	"WinDivert-9.9.9-Z/VERSION":             "9.9.9\n",
	"WinDivert-9.9.9-Z/include/windivert.h": "header",
	"WinDivert-9.9.9-Z/doc/WinDivert.html":  "doc",
	"WinDivert-9.9.9-Z/x64/WinDivert.dll":   "x64 dll",
	"WinDivert-9.9.9-Z/x64/WinDivert64.sys": "x64 sys",
	"WinDivert-9.9.9-Z/x64/WinDivert.lib":   "x64 lib",
	"WinDivert-9.9.9-Z/x64/netdump.exe":     "x64 sample",
	"WinDivert-9.9.9-Z/x86/WinDivert.dll":   "x86 dll",
	"WinDivert-9.9.9-Z/x86/WinDivert32.sys": "x86 sys",
	"WinDivert-9.9.9-Z/x86/WinDivert64.sys": "x64 sys",
	"WinDivert-9.9.9-Z/x86/WinDivert.lib":   "x86 lib",
}

// ttZip returns a zip holding files, by name, and its SHA-256.
func ttZip(t *testing.T, files map[string]string) ([]byte, string) {
	t.Helper()
	var buf bytes.Buffer
	zw := zip.NewWriter(&buf)
	for name, content := range files {
		w, err := zw.Create(name)
		if err == nil {
			_, err = w.Write([]byte(content))
		}
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := zw.Close(); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(buf.Bytes())
	return buf.Bytes(), hex.EncodeToString(sum[:])
}

// ttServe serves data at /WinDivert-9.9.9-Z.zip and returns its URL.
func ttServe(t *testing.T, data []byte) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/WinDivert-9.9.9-Z.zip" {
			http.NotFound(w, r)
			return
		}
		w.Write(data)
	}))
	t.Cleanup(srv.Close)
	return srv.URL + "/WinDivert-9.9.9-Z.zip"
}

// ttTree returns the files below root, by slash-separated path.
func ttTree(t *testing.T, root string) map[string]string {
	t.Helper()
	files := make(map[string]string)
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		data, err := os.ReadFile(path)
		rel, _ := filepath.Rel(root, path)
		files[filepath.ToSlash(rel)] = string(data)
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func ttWantNothingWritten(t *testing.T, root string) {
	t.Helper()
	if got := ttTree(t, root); len(got) != 0 {
		t.Errorf("wrote %q, want nothing", slices.Sorted(maps.Keys(got)))
	}
}

func TestRunMirrorsTheReleasesLicenseDLLsAndDriversAndWritesVersion(t *testing.T) {
	data, sum := ttZip(t, ttRelease)
	root := t.TempDir()
	if err := run(root, ttServe(t, data), "9.9.9-Z", sum); err != nil {
		t.Fatalf("run: %v", err)
	}
	got := ttTree(t, root)
	version := got["version.go"]
	delete(got, "version.go")
	want := map[string]string{
		"embedded/LICENSE":             "license",
		"embedded/x64/WinDivert.dll":   "x64 dll",
		"embedded/x64/WinDivert64.sys": "x64 sys",
		"embedded/x86/WinDivert.dll":   "x86 dll",
		"embedded/x86/WinDivert32.sys": "x86 sys",
		"embedded/x86/WinDivert64.sys": "x64 sys",
	}
	if !maps.Equal(got, want) {
		t.Errorf("wrote %q, want %q", got, want)
	}
	if !strings.HasPrefix(version, "// Code generated ") || !strings.Contains(version, `version = "9.9.9"`) || !strings.Contains(version, `release = "9.9.9-Z"`) {
		t.Errorf("version.go = %q, want generated code declaring the unexported version 9.9.9 and release 9.9.9-Z", version)
	}
	if formatted, err := format.Source([]byte(version)); err != nil || string(formatted) != version {
		t.Errorf("version.go is not gofmt-formatted: %v", err)
	}
}

func TestRunRemovesOtherFilesFromEmbedded(t *testing.T) {
	data, sum := ttZip(t, ttRelease)
	root := t.TempDir()
	stale := filepath.Join(root, "embedded", "x64", "stale.dll")
	if err := os.MkdirAll(filepath.Dir(stale), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(stale, []byte("stale"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := run(root, ttServe(t, data), "9.9.9-Z", sum); err != nil {
		t.Fatalf("run: %v", err)
	}
	if _, err := os.Stat(stale); !os.IsNotExist(err) {
		t.Errorf("stat %s: %v, want it removed", stale, err)
	}
}

func TestRunWritesNothingForAZipWithAnotherSum(t *testing.T) {
	data, _ := ttZip(t, ttRelease)
	root := t.TempDir()
	if err := run(root, ttServe(t, data), "9.9.9-Z", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "SHA-256") {
		t.Errorf("run = %v, want a SHA-256 mismatch", err)
	}
	ttWantNothingWritten(t, root)
}

func TestRunWritesNothingForAZipMissingAFile(t *testing.T) {
	for _, file := range append([]string{"VERSION"}, mirrored...) {
		t.Run(file, func(t *testing.T) {
			name := "WinDivert-9.9.9-Z/" + file
			release := maps.Clone(ttRelease)
			delete(release, name)
			data, sum := ttZip(t, release)
			root := t.TempDir()
			if err := run(root, ttServe(t, data), "9.9.9-Z", sum); err == nil || !strings.Contains(err.Error(), name) {
				t.Errorf("run = %v, want an error naming %s", err, name)
			}
			ttWantNothingWritten(t, root)
		})
	}
}

func TestRunWritesNothingForAZipOfAnotherVersion(t *testing.T) {
	release := maps.Clone(ttRelease)
	release["WinDivert-9.9.9-Z/VERSION"] = "9.9.8\n"
	data, sum := ttZip(t, release)
	root := t.TempDir()
	if err := run(root, ttServe(t, data), "9.9.9-Z", sum); err == nil || !strings.Contains(err.Error(), `"9.9.8"`) {
		t.Errorf("run = %v, want an error naming the zip's version 9.9.8", err)
	}
	ttWantNothingWritten(t, root)
}

func TestRunFailsWhenTheDownloadFails(t *testing.T) {
	url := strings.Replace(ttServe(t, nil), "9.9.9", "0.0.0", 1)
	root := t.TempDir()
	if err := run(root, url, "0.0.0-Z", strings.Repeat("0", 64)); err == nil || !strings.Contains(err.Error(), "404") {
		t.Errorf("run = %v, want the 404", err)
	}
	ttWantNothingWritten(t, root)
}

func TestReleaseURLIsTheZipOfTheVersionsGitHubRelease(t *testing.T) {
	const want = "https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip"
	if got := releaseURL("2.2.2-A"); got != want {
		t.Errorf("releaseURL(2.2.2-A) = %s, want %s", got, want)
	}
}

func TestFlagPatternsAcceptOnlyAReleaseAndAHexSum(t *testing.T) {
	for _, r := range []string{"1.2.3-A", "1.0-B", "1.2.3.4-Z"} {
		if !releasePattern.MatchString(r) {
			t.Errorf("release %q refused", r)
		}
	}
	for _, r := range []string{"", "1-A", "1.2.3", "1.2.3-a", "1.2.3-AB", "1.2.3-A/../x", "1.2.3-A?", "v1.2.3-A"} {
		if releasePattern.MatchString(r) {
			t.Errorf("release %q accepted", r)
		}
	}
	if sum := strings.Repeat("0a", 32); !sumPattern.MatchString(sum) {
		t.Errorf("SHA-256 %q refused", sum)
	}
	for _, s := range []string{strings.Repeat("0A", 32), strings.Repeat("0", 63), strings.Repeat("0", 65)} {
		if sumPattern.MatchString(s) {
			t.Errorf("SHA-256 %q accepted", s)
		}
	}
}
