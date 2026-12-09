package windivert

import _ "embed"

//go:embed embedded/x86/WinDivert.dll
var dll []byte

//go:embed embedded/x86/WinDivert32.sys
var sys32 []byte

//go:embed embedded/x86/WinDivert64.sys
var sys64 []byte

// stagedFiles are the files the DLL needs on disk: itself, first, and the drivers it installs from beside itself,
// WinDivert32.sys on 32-bit Windows and WinDivert64.sys under WOW64.
var stagedFiles = []stagedFile{{"WinDivert.dll", dll}, {"WinDivert32.sys", sys32}, {"WinDivert64.sys", sys64}}
