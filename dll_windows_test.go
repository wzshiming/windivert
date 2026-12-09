//go:build 386 || amd64

package windivert

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"slices"
	"strings"
	"testing"

	"golang.org/x/sys/windows"
)

// ttFiles are files to stage that are no WinDivert: a DLL and the driver it wants beside it.
var ttFiles = []stagedFile{{"test.dll", []byte("the DLL")}, {"test.sys", []byte("the driver")}}

// ttTemp makes the temporary directory one of the test's own until the test ends, and returns it.
func ttTemp(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("TMP", dir)
	t.Setenv("TEMP", dir)
	if got := os.TempDir(); !ttSameFile(t, got, dir) {
		t.Fatalf("os.TempDir() = %s, want %s", got, dir)
	}
	return dir
}

// ttWine reports whether the test runs under Wine, which does not do all that Windows does.
func ttWine() bool {
	return windows.NewLazySystemDLL("ntdll.dll").NewProc("wine_get_version").Find() == nil
}

func ttSameFile(t *testing.T, a, b string) bool {
	t.Helper()
	ai, err := os.Stat(a)
	if err != nil {
		t.Fatal(err)
	}
	bi, err := os.Stat(b)
	if err != nil {
		t.Fatal(err)
	}
	return os.SameFile(ai, bi)
}

// ttStageIn stages files in dir until the test ends.
func ttStageIn(t *testing.T, dir string, files []stagedFile) *staged {
	t.Helper()
	s, err := stageIn(dir, files)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(s.discard)
	return s
}

// ttStagedContent fails t unless dir holds files.
func ttStagedContent(t *testing.T, dir string, files []stagedFile) {
	t.Helper()
	for _, f := range files {
		got, err := os.ReadFile(filepath.Join(dir, f.name))
		if err != nil || !bytes.Equal(got, f.data) {
			t.Errorf("%s holds %q, %v; want %q", f.name, got, err, f.data)
		}
	}
}

// ttFileIDs returns what tells the files open on handles apart from any other on their volume.
func ttFileIDs(t *testing.T, handles []windows.Handle) [][2]uint32 {
	t.Helper()
	var ids [][2]uint32
	for _, h := range handles {
		var info windows.ByHandleFileInformation
		if err := windows.GetFileInformationByHandle(h, &info); err != nil {
			t.Fatal(err)
		}
		ids = append(ids, [2]uint32{info.FileIndexHigh, info.FileIndexLow})
	}
	return ids
}

func TestNewLazyDLLLoadsNothing(t *testing.T) {
	d := newLazyDLL("test.dll", ttFiles)
	p := d.NewProc("Test")
	if d.module.Load() != 0 || p.addr.Load() != 0 || d.path != "" || d.held != nil {
		t.Errorf("constructing a lazy DLL and proc loaded the module at %#x from %q", d.module.Load(), d.path)
	}
	if !slices.Equal(d.procs, []*lazyProc{p}) {
		t.Errorf("the lazy DLL knows the procs %v, want the one made", d.procs)
	}
}

func TestStageInWritesTheFilesAndKeepsThemFromChanging(t *testing.T) {
	dir := t.TempDir()
	s := ttStageIn(t, dir, ttFiles)
	ttStagedContent(t, dir, ttFiles)
	if len(s.held) != len(ttFiles) || s.own != "" {
		t.Errorf("staged holds %d handles and owns %q, want %d and no directory", len(s.held), s.own, len(ttFiles))
	}
	if filepath.Base(s.path) != ttFiles[0].name || !ttSameFile(t, s.path, filepath.Join(dir, ttFiles[0].name)) {
		t.Errorf("staged path %s, want that of %s in %s", s.path, ttFiles[0].name, dir)
	}
	for _, f := range ttFiles {
		path := filepath.Join(dir, f.name)
		if err := os.WriteFile(path, []byte("other content"), 0o644); err == nil {
			t.Errorf("%s was written while staged", f.name)
		}
		if err := os.Remove(path); err == nil {
			t.Errorf("%s was removed while staged", f.name)
		}
		if err := os.Rename(path, path+".moved"); err == nil {
			t.Errorf("%s was renamed while staged", f.name)
		}
	}
	ttStagedContent(t, dir, ttFiles)
	s.discard()
	for _, f := range ttFiles {
		if err := os.Remove(filepath.Join(dir, f.name)); err != nil {
			t.Errorf("%s cannot be removed once discarded: %v", f.name, err)
		}
	}
}

func TestStageInLeavesFilesThatHoldTheContentAlone(t *testing.T) {
	dir := t.TempDir()
	first, err := stageIn(dir, ttFiles)
	if err != nil {
		t.Fatal(err)
	}
	// Two processes may hold the same files at once.
	second := ttStageIn(t, dir, ttFiles)
	want := ttFileIDs(t, first.held)
	first.discard()
	third := ttStageIn(t, dir, ttFiles)
	for name, s := range map[string]*staged{"while they are held": second, "once they are released": third} {
		if got := ttFileIDs(t, s.held); !slices.Equal(got, want) {
			t.Errorf("staging again %s wrote new files: %v, want %v", name, got, want)
		}
	}
}

func TestStageInReplacesAFileThatDiffers(t *testing.T) {
	for name, content := range map[string]string{
		"shorter": "the DL", "longer": "the DLL and more", "different": "THE dll", "empty": "",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			if err := os.WriteFile(filepath.Join(dir, ttFiles[0].name), []byte(content), 0o644); err != nil {
				t.Fatal(err)
			}
			ttStageIn(t, dir, ttFiles)
			ttStagedContent(t, dir, ttFiles)
			// The file it was written as is gone.
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != len(ttFiles) {
				t.Errorf("the directory holds %v, %v; want only the %d files", entries, err, len(ttFiles))
			}
		})
	}
}

// ttBlock makes dir hold other content under the name of the first of files, in a file that cannot be replaced until
// the test ends.
func ttBlock(t *testing.T, dir string, files []stagedFile) {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, files[0].name)
	if err := os.WriteFile(path, []byte("other content"), 0o644); err != nil {
		t.Fatal(err)
	}
	// An open file that is not shared for deleting cannot be renamed over.
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
}

func TestStageInFailsForAFileThatDiffersAndCannotBeReplaced(t *testing.T) {
	dir := t.TempDir()
	ttBlock(t, dir, ttFiles)
	s, err := stageIn(dir, ttFiles)
	if err == nil {
		s.discard()
		t.Fatal("stageIn = nil beside a file of other content that is held open, want an error")
	}
	if !errors.Is(err, errStagedFileDiffers) {
		t.Errorf("stageIn = %v, want it to say the file differs", err)
	}
	if entries, err := os.ReadDir(dir); err != nil || len(entries) != 1 {
		t.Errorf("the directory holds %v, %v; want only the file that was there", entries, err)
	}
}

func TestStageDirIsOfTheVersionAndTheContent(t *testing.T) {
	temp := ttTemp(t)
	dir := stageDir(ttFiles)
	if filepath.Dir(dir) != filepath.Clean(os.TempDir()) || !strings.HasPrefix(filepath.Base(dir), "windivert-"+version+"-") {
		t.Errorf("stageDir = %s, want windivert-%s-… in %s", dir, version, temp)
	}
	if again := stageDir(slices.Clone(ttFiles)); again != dir {
		t.Errorf("stageDir = %s, then %s for the same files", dir, again)
	}
	for name, files := range map[string][]stagedFile{
		"other content": {{"test.dll", []byte("the DLl")}, ttFiles[1]},
		"another name":  {{"other.dll", ttFiles[0].data}, ttFiles[1]},
		"a file less":   ttFiles[:1],
		// Content that moves from one file to the next.
		"another split": {{"test.dll", []byte("the DLLtest.sys")}, {"test.sys", []byte(" 10\nthe driver")}},
	} {
		if other := stageDir(files); other == dir {
			t.Errorf("stageDir of %s is that of the files, %s", name, dir)
		}
	}
	if stageDir(stagedFiles) == dir {
		t.Errorf("stageDir of the embedded files is that of the test's, %s", dir)
	}
}

func TestStageSharesADirectoryOfTheTemporaryOne(t *testing.T) {
	ttTemp(t)
	s, err := stage(ttFiles)
	if err != nil {
		t.Fatal(err)
	}
	defer s.discard()
	dir := stageDir(ttFiles)
	ttStagedContent(t, dir, ttFiles)
	if s.own != "" || !ttSameFile(t, filepath.Dir(s.path), dir) {
		t.Errorf("staged at %s, owning %q; want the shared %s", s.path, s.own, dir)
	}
	s.discard()
	// The next process finds them there.
	ttStagedContent(t, dir, ttFiles)
}

func TestStageFallsBackToADirectoryOfItsOwn(t *testing.T) {
	temp := ttTemp(t)
	shared := stageDir(ttFiles)
	ttBlock(t, shared, ttFiles)
	s, err := stage(ttFiles)
	if err != nil {
		t.Fatalf("stage = %v beside a shared directory that cannot be used, want a directory of its own", err)
	}
	defer s.discard()
	if s.own == "" || ttSameFile(t, s.own, shared) || !ttSameFile(t, filepath.Dir(s.own), temp) || !ttSameFile(t, filepath.Dir(s.path), s.own) {
		t.Errorf("staged at %s, owning %q; want a new directory in %s", s.path, s.own, temp)
	}
	ttStagedContent(t, s.own, ttFiles)
	s.discard()
	if _, err := os.Stat(s.own); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the directory of its own is still there once discarded: %v", err)
	}
}

func TestStageInRefusesADriverThatIsNotBesideTheDLL(t *testing.T) {
	dir, elsewhere := t.TempDir(), t.TempDir()
	driver := ttFiles[1]
	target := filepath.Join(elsewhere, driver.name)
	if err := os.WriteFile(target, driver.data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, filepath.Join(dir, driver.name)); err != nil {
		t.Skipf("no symbolic link for the test: %v", err)
	}
	if ttWine() {
		t.Skip("Wine does not resolve the link in the path of an open file")
	}
	s, err := stageIn(dir, ttFiles)
	if err == nil {
		s.discard()
		t.Fatal("stageIn = nil for a driver that is a link to a file elsewhere, want an error")
	}
	if !strings.Contains(err.Error(), "beside the DLL") {
		t.Errorf("stageIn = %v, want it to say the driver is not beside the DLL", err)
	}
}

func TestStageInRefusesAPathTheDLLHasNoRoomFor(t *testing.T) {
	dir := t.TempDir()
	// A path of MAX_PATH-1 characters is the longest that every Windows opens, and one more than the DLL has room for
	// in the path of its driver.
	pad := windows.MAX_PATH - 1 - len(filepath.Join(dir, ttFiles[0].name))
	if pad < 2 || pad > 200 {
		t.Skipf("no path of %d characters under %s", windows.MAX_PATH-1, dir)
	}
	dir = filepath.Join(dir, strings.Repeat("d", pad-1))
	if n := len(filepath.Join(dir, ttFiles[0].name)); n != windows.MAX_PATH-1 || len(ttFiles[1].name) != len(ttFiles[0].name) {
		t.Fatalf("the files are at paths of %d characters, want %d", n, windows.MAX_PATH-1)
	}
	s, err := stageIn(dir, ttFiles)
	if err == nil {
		s.discard()
		t.Fatalf("stageIn = nil in a directory of %d characters, want an error", len(dir))
	}
	// Wine does not return a path of that length for an open file.
	if !strings.Contains(err.Error(), "the path is longer than") && !ttWine() {
		t.Errorf("stageIn = %v, want it to say the path is too long", err)
	}
}

func TestLazyProcFindReturnsAnErrorForAnInvalidImage(t *testing.T) {
	ttTemp(t)
	files := []stagedFile{{"test.dll", []byte("not a PE image")}}
	d := newLazyDLL("test.dll", files)
	p := d.NewProc("Test")
	for i := range 2 {
		if err := p.Find(); err == nil {
			t.Fatalf("Find #%d of an invalid image = nil, want an error", i+1)
		}
		if _, err := p.address(); err == nil {
			t.Fatalf("address #%d of an invalid image = nil, want an error", i+1)
		}
	}
	if d.module.Load() != 0 || d.path != "" || d.held != nil {
		t.Error("an invalid image left a module behind")
	}
	// Nothing holds the file that would not load.
	if err := os.Remove(filepath.Join(stageDir(files), "test.dll")); err != nil {
		t.Errorf("the file of the failed load is still held: %v", err)
	}
}

func TestLazyProcFindReturnsAnErrorForAMissingExport(t *testing.T) {
	p := modwindivert.NewProc("WinDivertNoSuchExport")
	defer func() {
		modwindivert.procs = slices.DeleteFunc(modwindivert.procs, func(q *lazyProc) bool { return q == p })
	}()
	if err := p.Find(); err == nil || !strings.Contains(err.Error(), "WinDivertNoSuchExport") {
		t.Errorf("Find = %v, want an error naming the export", err)
	}
	if modwindivert.module.Load() == 0 {
		t.Error("the DLL is not loaded though only an export is missing")
	}
}

func TestDLLIsLoadedFromBesideItsDrivers(t *testing.T) {
	if err := modwindivert.Load(); err != nil {
		t.Fatal(err)
	}
	buf := make([]uint16, 2*windows.MAX_PATH)
	n, err := windows.GetModuleFileName(windows.Handle(modwindivert.module.Load()), &buf[0], uint32(len(buf)))
	if err != nil {
		t.Fatal(err)
	}
	loaded := windows.UTF16ToString(buf[:n])
	if !strings.EqualFold(loaded, modwindivert.path) {
		t.Errorf("the DLL is loaded from %s, want the staged %s", loaded, modwindivert.path)
	}
	// What the DLL was loaded as is what it was verified as, and its drivers are beside it under their names.
	dir := filepath.Dir(loaded)
	ttStagedContent(t, dir, stagedFiles)
	if len(modwindivert.held) != len(stagedFiles) {
		t.Errorf("%d files are held, want the %d staged", len(modwindivert.held), len(stagedFiles))
	}
	for _, f := range stagedFiles {
		if err := os.WriteFile(filepath.Join(dir, f.name), []byte("other content"), 0o644); err == nil {
			t.Errorf("%s was written while the DLL is loaded", f.name)
		}
	}
	ttStagedContent(t, dir, stagedFiles)
	if len(windows.StringToUTF16(filepath.Join(dir, "WinDivert64.sys"))) >= windows.MAX_PATH {
		t.Errorf("%s leaves the DLL no room for the path of its driver", dir)
	}
}

// ttUnboundExports are the exports of the DLL the package has no proc for: what Go and its libraries do themselves.
var ttUnboundExports = []string{
	"WinDivertHelperDecrementTTL",
	"WinDivertHelperFormatIPv4Address",
	"WinDivertHelperFormatIPv6Address",
	"WinDivertHelperHtonIPv6Address",
	"WinDivertHelperHtonIpv6Address",
	"WinDivertHelperHtonl",
	"WinDivertHelperHtonll",
	"WinDivertHelperHtons",
	"WinDivertHelperNtohIPv6Address",
	"WinDivertHelperNtohIpv6Address",
	"WinDivertHelperNtohl",
	"WinDivertHelperNtohll",
	"WinDivertHelperNtohs",
	"WinDivertHelperParseIPv4Address",
	"WinDivertHelperParseIPv6Address",
	"WinDivertHelperParsePacket",
}

func TestEveryExportOfTheDLLHasAProcOrIsLeftOut(t *testing.T) {
	f, _ := ttPE(t, map[string]string{"386": "x86", "amd64": "x64"}[runtime.GOARCH]+"/WinDivert.dll")
	exports, _ := ttExportedNames(t, f)
	slices.Sort(exports)
	var procs []string
	for _, p := range modwindivert.procs {
		procs = append(procs, p.Name)
		if err := p.Find(); err != nil {
			t.Error(err)
		}
	}
	if len(procs) != 14 {
		t.Errorf("the package has %d procs, want 14: %q", len(procs), procs)
	}
	procs = append(procs, ttUnboundExports...)
	slices.Sort(procs)
	if !slices.Equal(procs, exports) {
		t.Errorf("the procs of the package and what it leaves out are %q, want the exports of the DLL, %q", procs, exports)
	}
}
