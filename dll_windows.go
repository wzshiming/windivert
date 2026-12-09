//go:build 386 || amd64

package windivert

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"

	"golang.org/x/sys/windows"
)

// stagedFile is a file the DLL needs on disk, by the name it has there.
type stagedFile struct {
	name string
	data []byte
}

func newLazyDLL(name string, files []stagedFile) *lazyDLL {
	return &lazyDLL{Name: name, files: files}
}

func (d *lazyDLL) NewProc(name string) *lazyProc {
	p := &lazyProc{dll: d, Name: name}
	d.procs = append(d.procs, p)
	return p
}

type lazyProc struct {
	Name string
	mu   sync.Mutex
	dll  *lazyDLL
	addr atomic.Uintptr
}

func (p *lazyProc) Find() error {
	if p.addr.Load() != 0 {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.addr.Load() != 0 {
		return nil
	}

	err := p.dll.Load()
	if err != nil {
		return fmt.Errorf("windivert: loading %v: %w", p.dll.Name, err)
	}
	addr, err := windows.GetProcAddress(windows.Handle(p.dll.module.Load()), p.Name)
	if err != nil {
		return fmt.Errorf("windivert: finding %v in %v: %w", p.Name, p.dll.Name, err)
	}

	p.addr.Store(addr)
	return nil
}

// address returns the address of the proc, loading the DLL first if need be.
func (p *lazyProc) address() (uintptr, error) {
	if err := p.Find(); err != nil {
		return 0, err
	}
	return p.addr.Load(), nil
}

// lazyDLL puts its files on disk and loads the first of them, the DLL, on first use, and never frees it. A failed load
// is tried again by the next use.
type lazyDLL struct {
	Name  string
	files []stagedFile
	// procs are the procs NewProc returned, all made before anything loads.
	procs  []*lazyProc
	mu     sync.Mutex
	module atomic.Uintptr
	// path is where the module was loaded from, and held are the handles that keep its files there unchanged; both
	// are set before module is.
	path string
	held []windows.Handle
}

func (d *lazyDLL) Load() error {
	if d.module.Load() != 0 {
		return nil
	}
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.module.Load() != 0 {
		return nil
	}

	s, err := stage(d.files)
	if err != nil {
		return fmt.Errorf("staging its files: %w", err)
	}
	// The path is absolute, so the flag only makes the DLL's own imports resolve from System32.
	module, err := windows.LoadLibraryEx(s.path, 0, windows.LOAD_LIBRARY_SEARCH_SYSTEM32)
	if err != nil {
		s.discard()
		return fmt.Errorf("%s: %w", s.path, err)
	}
	d.path, d.held = s.path, s.held
	d.module.Store(uintptr(module))
	return nil
}

// staged is a set of files on disk in one directory.
type staged struct {
	// path is the path of the first file, the DLL, with every link in it resolved.
	path string
	// held are handles of the files, which keep them from being written, renamed or deleted while open.
	held []windows.Handle
	// own is the directory if it is this process's alone, to be removed when the files are not used after all.
	own string
}

// discard closes the handles of s and removes its directory if no other process shares it. It does so once.
func (s *staged) discard() {
	closeHandles(s.held)
	s.held = nil
	if s.own != "" {
		os.RemoveAll(s.own)
	}
}

func closeHandles(handles []windows.Handle) {
	for _, h := range handles {
		windows.CloseHandle(h)
	}
}

// stageDir returns the directory that every process with these files shares: one per version and content in the
// temporary directory, so that the 386 and amd64 files, which have the same names, do not meet.
func stageDir(files []stagedFile) string {
	h := sha256.New()
	for _, f := range files {
		fmt.Fprintf(h, "%s %d\n", f.name, len(f.data))
		h.Write(f.data)
	}
	return filepath.Join(os.TempDir(), fmt.Sprintf("windivert-%s-%x", version, h.Sum(nil)[:8]))
}

// stage puts files on disk, in the directory processes share or, if that one cannot be used, such as when it holds
// other content that cannot be replaced, in a new one that stays behind.
func stage(files []stagedFile) (*staged, error) {
	s, err := stageIn(stageDir(files), files)
	if err == nil {
		return s, nil
	}
	own, ownErr := os.MkdirTemp("", "windivert-")
	if ownErr != nil {
		return nil, errors.Join(err, ownErr)
	}
	if s, ownErr = stageIn(own, files); ownErr != nil {
		os.RemoveAll(own)
		return nil, errors.Join(err, ownErr)
	}
	s.own = own
	return s, nil
}

// stageIn makes dir hold files and returns them held open. The DLL looks for its drivers by name in the directory it
// was loaded from, so each file after the first has to be, once links are resolved, beside the first under its name.
func stageIn(dir string, files []stagedFile) (*staged, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := new(staged)
	for i, f := range files {
		h, err := stageFile(filepath.Join(dir, f.name), f.data)
		if err != nil {
			closeHandles(s.held)
			return nil, err
		}
		s.held = append(s.held, h)
		// The handle names the file whatever is done to the path from here on: a directory with an open file in
		// it cannot be renamed or replaced by a link.
		final, err := finalPath(h)
		if err == nil && i == 0 {
			s.path = final
		} else if want := filepath.Join(filepath.Dir(s.path), f.name); err == nil && !strings.EqualFold(final, want) {
			err = fmt.Errorf("%s is %s, not %s beside the DLL", filepath.Join(dir, f.name), final, want)
		}
		// The DLL builds the path of its driver in a buffer of MAX_PATH characters, and wants one to spare.
		if err == nil && len(windows.StringToUTF16(final)) >= windows.MAX_PATH {
			err = fmt.Errorf("%s: the path is longer than %d characters", final, windows.MAX_PATH-2)
		}
		if err != nil {
			closeHandles(s.held)
			return nil, err
		}
	}
	return s, nil
}

// stageFile makes the file at path hold data, writing it unless it does already, and returns it held open.
func stageFile(path string, data []byte) (windows.Handle, error) {
	h, err := openVerified(path, data)
	if err == nil {
		return h, nil
	}
	// Replacing the file fails while another process holds it open; that one may hold the right content.
	writeErr := replaceFile(path, data)
	if h, err = openVerified(path, data); err != nil {
		return 0, fmt.Errorf("%s: %w", path, errors.Join(writeErr, err))
	}
	return h, nil
}

var errStagedFileDiffers = errors.New("the file does not hold the embedded content")

// openVerified opens the file at path for reading, sharing it only for reading, and returns the handle if the file
// holds want: until the handle is closed, the file can be neither written nor renamed nor deleted.
func openVerified(path string, want []byte) (windows.Handle, error) {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return 0, err
	}
	h, err := windows.CreateFile(p, windows.GENERIC_READ, windows.FILE_SHARE_READ, nil, windows.OPEN_EXISTING, windows.FILE_ATTRIBUTE_NORMAL, 0)
	if err != nil {
		return 0, err
	}
	// One byte more than wanted tells a longer file apart.
	got, err := readHandle(h, len(want)+1)
	if err == nil && !bytes.Equal(got, want) {
		err = errStagedFileDiffers
	}
	if err != nil {
		windows.CloseHandle(h)
		return 0, err
	}
	return h, nil
}

// readHandle reads up to n bytes from the start of the file h was just opened on.
func readHandle(h windows.Handle, n int) ([]byte, error) {
	buf := make([]byte, n)
	read := 0
	for read < n {
		var done uint32
		if err := windows.ReadFile(h, buf[read:], &done, nil); err != nil {
			if err == windows.ERROR_HANDLE_EOF {
				break
			}
			return nil, err
		}
		if done == 0 {
			break
		}
		read += int(done)
	}
	return buf[:read], nil
}

// replaceFile writes data to a new file beside path and renames it to path.
func replaceFile(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), filepath.Base(path)+".*.tmp")
	if err != nil {
		return err
	}
	_, err = tmp.Write(data)
	if closeErr := tmp.Close(); err == nil {
		err = closeErr
	}
	if err == nil {
		err = os.Rename(tmp.Name(), path)
	}
	if err != nil {
		os.Remove(tmp.Name())
	}
	return err
}

// finalPath returns the path of the file h is open on, with every link resolved, as a drive or UNC path.
func finalPath(h windows.Handle) (string, error) {
	buf := make([]uint16, windows.MAX_PATH)
	for {
		n, err := windows.GetFinalPathNameByHandle(h, &buf[0], uint32(len(buf)), 0)
		if err != nil {
			return "", err
		}
		if n < uint32(len(buf)) {
			break
		}
		// It is the size that the path needs.
		buf = make([]uint16, n+1)
	}
	path := windows.UTF16ToString(buf)
	if rest, ok := strings.CutPrefix(path, `\\?\UNC\`); ok {
		return `\\` + rest, nil
	}
	return strings.TrimPrefix(path, `\\?\`), nil
}
