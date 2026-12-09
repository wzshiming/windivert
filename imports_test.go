package windivert

import (
	"bytes"
	"debug/pe"
	"encoding/binary"
	"maps"
	"slices"
	"strings"
	"testing"
)

// ttDLLs are the embedded DLLs, one per port.
var ttDLLs = []string{"x64/WinDivert.dll", "x86/WinDivert.dll"}

// ttImports are the libraries the embedded DLLs import: the DLL is loaded with its imports resolved from System32 only.
var ttImports = []string{"advapi32.dll", "kernel32.dll"}

// ttExports are the functions the embedded DLLs export, those of windivert.h.
var ttExports = []string{
	"WinDivertClose",
	"WinDivertGetParam",
	"WinDivertHelperCalcChecksums",
	"WinDivertHelperCompileFilter",
	"WinDivertHelperDecrementTTL",
	"WinDivertHelperEvalFilter",
	"WinDivertHelperFormatFilter",
	"WinDivertHelperFormatIPv4Address",
	"WinDivertHelperFormatIPv6Address",
	"WinDivertHelperHashPacket",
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
	"WinDivertOpen",
	"WinDivertRecv",
	"WinDivertRecvEx",
	"WinDivertSend",
	"WinDivertSendEx",
	"WinDivertSetParam",
	"WinDivertShutdown",
}

// ttExportedNames returns the names f exports, which debug/pe does not parse, and the number of functions it exports.
func ttExportedNames(t *testing.T, f *pe.File) (names []string, functions int) {
	t.Helper()
	dir := ttDataDirectory(f, pe.IMAGE_DIRECTORY_ENTRY_EXPORT)
	if dir.Size == 0 {
		return nil, 0
	}
	// An IMAGE_EXPORT_DIRECTORY holds NumberOfFunctions at offset 20, NumberOfNames at 24 and, at 32, the RVA of an
	// array of the RVAs of the names.
	table := ttRVA(t, f, dir.VirtualAddress)
	if len(table) < 40 {
		t.Fatalf("export directory of %d bytes", len(table))
	}
	functions = int(binary.LittleEndian.Uint32(table[20:]))
	count := int(binary.LittleEndian.Uint32(table[24:]))
	rvas := ttRVA(t, f, binary.LittleEndian.Uint32(table[32:]))
	if len(rvas) < 4*count {
		t.Fatalf("%d export names in %d bytes", count, len(rvas))
	}
	for i := range count {
		name, _, _ := bytes.Cut(ttRVA(t, f, binary.LittleEndian.Uint32(rvas[4*i:])), []byte{0})
		names = append(names, string(name))
	}
	return names, functions
}

func TestEmbeddedDLLsImportOnlyTheseSystemLibraries(t *testing.T) {
	for _, name := range ttDLLs {
		t.Run(name, func(t *testing.T) {
			f, _ := ttPE(t, name)
			// debug/pe returns imports as "symbol:library"; ImportedLibraries returns nothing for PE files.
			symbols, err := f.ImportedSymbols()
			if err != nil {
				t.Fatal(err)
			}
			libs := make(map[string]bool)
			for _, s := range symbols {
				_, lib, _ := strings.Cut(s, ":")
				libs[strings.ToLower(lib)] = true
			}
			if got := slices.Sorted(maps.Keys(libs)); !slices.Equal(got, ttImports) {
				t.Errorf("imports %q, want %q", got, ttImports)
			}
			const imageDirectoryEntryDelayImport = 13
			if dir := ttDataDirectory(f, imageDirectoryEntryDelayImport); dir.Size != 0 {
				t.Errorf("delay-load import directory %+v, want none", dir)
			}
		})
	}
}

func TestEmbeddedDLLsExportTheFunctionsOfTheHeader(t *testing.T) {
	for _, name := range ttDLLs {
		t.Run(name, func(t *testing.T) {
			f, _ := ttPE(t, name)
			got, functions := ttExportedNames(t, f)
			slices.Sort(got)
			if !slices.Equal(got, ttExports) {
				t.Errorf("exports %q, want %q", got, ttExports)
			}
			if functions != len(got) {
				t.Errorf("%d functions exported under %d names, want none by ordinal alone", functions, len(got))
			}
		})
	}
}
