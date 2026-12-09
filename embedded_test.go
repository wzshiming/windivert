package windivert

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"debug/pe"
	"encoding/asn1"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io/fs"
	"math/big"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// ttBinaries are the PE files under embedded, by the name the release gives them: the DLL and the drivers it installs,
// of which the x86 one takes the 64-bit driver along for a 32-bit process on 64-bit Windows.
var ttBinaries = []struct {
	name    string
	machine uint16
	driver  bool
}{
	{"x64/WinDivert.dll", pe.IMAGE_FILE_MACHINE_AMD64, false},
	{"x64/WinDivert64.sys", pe.IMAGE_FILE_MACHINE_AMD64, true},
	{"x86/WinDivert.dll", pe.IMAGE_FILE_MACHINE_I386, false},
	{"x86/WinDivert32.sys", pe.IMAGE_FILE_MACHINE_I386, true},
	{"x86/WinDivert64.sys", pe.IMAGE_FILE_MACHINE_AMD64, true},
}

// ttDriverSigner is the organization the drivers are signed by, which the WinDivert releases name.
const ttDriverSigner = "成都密思听科技有限公司"

// ttEmbeddedNames returns the names of the files under embedded.
func ttEmbeddedNames() []string {
	names := []string{"LICENSE"}
	for _, b := range ttBinaries {
		names = append(names, b.name)
	}
	return names
}

func ttEmbeddedFile(t *testing.T, name string) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("embedded", filepath.FromSlash(name)))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// ttPE parses the embedded PE file name.
func ttPE(t *testing.T, name string) (*pe.File, []byte) {
	t.Helper()
	data := ttEmbeddedFile(t, name)
	f, err := pe.NewFile(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { f.Close() })
	return f, data
}

// ttDataDirectory returns the entry of f's data directory at index.
func ttDataDirectory(f *pe.File, index int) pe.DataDirectory {
	switch h := f.OptionalHeader.(type) {
	case *pe.OptionalHeader32:
		return h.DataDirectory[index]
	case *pe.OptionalHeader64:
		return h.DataDirectory[index]
	}
	return pe.DataDirectory{}
}

// ttRVA returns f's bytes from the relative virtual address rva to the end of its section.
func ttRVA(t *testing.T, f *pe.File, rva uint32) []byte {
	t.Helper()
	for _, s := range f.Sections {
		if rva >= s.VirtualAddress && rva < s.VirtualAddress+s.VirtualSize {
			data, err := s.Data()
			if err != nil {
				t.Fatal(err)
			}
			if off := rva - s.VirtualAddress; off < uint32(len(data)) {
				return data[off:]
			}
		}
	}
	t.Fatalf("RVA %#x is in no section", rva)
	return nil
}

// ttSigner returns the certificate of the first signer of the Authenticode signature of the PE file f, whose bytes are data.
func ttSigner(t *testing.T, f *pe.File, data []byte) *x509.Certificate {
	t.Helper()
	dir := ttDataDirectory(f, pe.IMAGE_DIRECTORY_ENTRY_SECURITY)
	// The security directory gives the file offset of a WIN_CERTIFICATE: length, revision, type, then the signature.
	end := uint64(dir.VirtualAddress) + uint64(dir.Size)
	if dir.Size < 8 || end > uint64(len(data)) {
		t.Fatalf("no Authenticode signature: security directory %+v in %d bytes", dir, len(data))
	}
	cert := data[dir.VirtualAddress:end]
	size := binary.LittleEndian.Uint32(cert)
	const winCertTypePKCSSignedData = 2
	if size < 8 || size > dir.Size || binary.LittleEndian.Uint16(cert[6:]) != winCertTypePKCSSignedData {
		t.Fatalf("WIN_CERTIFICATE header %x holds no PKCS #7 SignedData", cert[:8])
	}
	var info struct {
		Type    asn1.ObjectIdentifier
		Content asn1.RawValue `asn1:"explicit,tag:0"`
	}
	if _, err := asn1.Unmarshal(cert[8:size], &info); err != nil {
		t.Fatalf("ContentInfo: %v", err)
	}
	// SignedData is version, digest algorithms, content, optional [0] certificates and [1] CRLs, then signer infos.
	var signedData []asn1.RawValue
	if _, err := asn1.Unmarshal(info.Content.Bytes, &signedData); err != nil || len(signedData) < 4 {
		t.Fatalf("SignedData of %d elements: %v", len(signedData), err)
	}
	var certs []*x509.Certificate
	for _, e := range signedData {
		if e.Class == asn1.ClassContextSpecific && e.Tag == 0 {
			var err error
			if certs, err = x509.ParseCertificates(e.Bytes); err != nil {
				t.Fatalf("certificates: %v", err)
			}
		}
	}
	var signerInfos []asn1.RawValue
	if _, err := asn1.UnmarshalWithParams(signedData[len(signedData)-1].FullBytes, &signerInfos, "set"); err != nil || len(signerInfos) == 0 {
		t.Fatalf("%d signer infos: %v", len(signerInfos), err)
	}
	var signer struct {
		Version int
		ID      struct {
			Issuer asn1.RawValue
			Serial *big.Int
		}
	}
	if _, err := asn1.Unmarshal(signerInfos[0].FullBytes, &signer); err != nil {
		t.Fatalf("signer info: %v", err)
	}
	for _, c := range certs {
		if bytes.Equal(c.RawIssuer, signer.ID.Issuer.FullBytes) && c.SerialNumber.Cmp(signer.ID.Serial) == 0 {
			return c
		}
	}
	t.Fatalf("none of the %d certificates is the signer's", len(certs))
	return nil
}

// ttEmbeddedLayoutError reports how the tree under root differs from the embedded payload's layout,
// ignoring entries named with a leading dot, such as the gitignored .DS_Store.
func ttEmbeddedLayoutError(root string) error {
	var got []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || path == root {
			return err
		}
		if strings.HasPrefix(d.Name(), ".") {
			if d.IsDir() {
				return filepath.SkipDir
			}
			return nil
		}
		rel, err := filepath.Rel(root, path)
		got = append(got, filepath.ToSlash(rel))
		return err
	})
	if err != nil {
		return err
	}
	want := []string{"x64", "x86"}
	want = append(want, ttEmbeddedNames()...)
	slices.Sort(got)
	if slices.Sort(want); !slices.Equal(got, want) {
		return fmt.Errorf("embedded holds %q, want %q", got, want)
	}
	return nil
}

func TestEmbeddedHoldsOnlyTheLicenseAndTheBinariesOfTheRelease(t *testing.T) {
	if err := ttEmbeddedLayoutError("embedded"); err != nil {
		t.Error(err)
	}
}

// ttLayoutDir returns a temp directory holding the expected embedded files, plus extra, minus missing.
func ttLayoutDir(t *testing.T, extra []string, missing string) string {
	t.Helper()
	root := t.TempDir()
	for _, name := range append(ttEmbeddedNames(), extra...) {
		if name == missing {
			continue
		}
		path := filepath.Join(root, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, nil, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return root
}

func TestEmbeddedLayoutIgnoresDotFiles(t *testing.T) {
	root := ttLayoutDir(t, []string{".DS_Store", "x64/.DS_Store"}, "")
	if err := ttEmbeddedLayoutError(root); err != nil {
		t.Error(err)
	}
}

func TestEmbeddedLayoutRejectsAnExtraFile(t *testing.T) {
	root := ttLayoutDir(t, []string{"foo.txt"}, "")
	if err := ttEmbeddedLayoutError(root); err == nil || !strings.Contains(err.Error(), `"foo.txt"`) {
		t.Errorf("got %v, want an error naming foo.txt", err)
	}
}

func TestEmbeddedLayoutRejectsAMissingDriver(t *testing.T) {
	root := ttLayoutDir(t, nil, "x86/WinDivert64.sys")
	if err := ttEmbeddedLayoutError(root); err == nil || !strings.Contains(err.Error(), `"x86/WinDivert64.sys"`) {
		t.Errorf("got %v, want an error naming x86/WinDivert64.sys", err)
	}
}

func TestEmbeddedBinariesAreForTheirArchitecture(t *testing.T) {
	for _, b := range ttBinaries {
		t.Run(b.name, func(t *testing.T) {
			f, _ := ttPE(t, b.name)
			if f.Machine != b.machine {
				t.Errorf("machine %#x, want %#x", f.Machine, b.machine)
			}
			var subsystem uint16
			switch h := f.OptionalHeader.(type) {
			case *pe.OptionalHeader32:
				subsystem = h.Subsystem
			case *pe.OptionalHeader64:
				subsystem = h.Subsystem
			}
			// A DLL is marked as one, and a driver is an image of the native subsystem.
			if dll := f.Characteristics&pe.IMAGE_FILE_DLL != 0; dll == b.driver || (subsystem == pe.IMAGE_SUBSYSTEM_NATIVE) != b.driver {
				t.Errorf("characteristics %#x, subsystem %d; want driver %v", f.Characteristics, subsystem, b.driver)
			}
		})
	}
}

// The drivers are what Windows checks the signature of. The release's DLLs carry none: they are the release's by the
// SHA-256 of its archive, which go generate checks, alone.
func TestEmbeddedDriversAreSignedAndDLLsAreNot(t *testing.T) {
	for _, b := range ttBinaries {
		t.Run(b.name, func(t *testing.T) {
			f, data := ttPE(t, b.name)
			if !b.driver {
				if dir := ttDataDirectory(f, pe.IMAGE_DIRECTORY_ENTRY_SECURITY); dir.Size != 0 {
					t.Errorf("security directory %+v, want none: pin the DLL's signer", dir)
				}
				return
			}
			if signer := ttSigner(t, f, data); !slices.Contains(signer.Subject.Organization, ttDriverSigner) {
				t.Errorf("signed by %s, want %s", signer.Subject, ttDriverSigner)
			}
		})
	}
}

func TestEmbeddedX86DirectoryHoldsTheSame64BitDriver(t *testing.T) {
	if !bytes.Equal(ttEmbeddedFile(t, "x86/WinDivert64.sys"), ttEmbeddedFile(t, "x64/WinDivert64.sys")) {
		t.Error("x86/WinDivert64.sys differs from x64/WinDivert64.sys")
	}
}

func TestREADMEDocumentsTheEmbeddedFilesAndVersion(t *testing.T) {
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	for _, s := range []string{"WinDivert " + version + ",", "WinDivert-" + release + ".zip"} {
		if !bytes.Contains(readme, []byte(s)) {
			t.Errorf("README.md lacks %q", s)
		}
	}
	lines := strings.Split(string(readme), "\n")
	for _, name := range ttEmbeddedNames() {
		sum := sha256.Sum256(ttEmbeddedFile(t, name))
		row := "| [embedded/" + name + "](embedded/" + name + ") |"
		if !slices.ContainsFunc(lines, func(l string) bool {
			return strings.Contains(l, row) && strings.Contains(l, "`"+hex.EncodeToString(sum[:])+"`")
		}) {
			t.Errorf("README.md has no table row for embedded/%s with its SHA-256 %x", name, sum)
		}
	}
}

func TestVersionIsThatOfTheRelease(t *testing.T) {
	if Version() != version || !strings.HasPrefix(release, version+"-") {
		t.Errorf("Version() = %q, version %q, release %q", Version(), version, release)
	}
}
