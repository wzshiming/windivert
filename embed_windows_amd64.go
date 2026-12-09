package windivert

import _ "embed"

//go:embed embedded/x64/WinDivert.dll
var dll []byte

//go:embed embedded/x64/WinDivert64.sys
var sys64 []byte

// stagedFiles are the files the DLL needs on disk: itself, first, and the driver it installs from beside itself.
var stagedFiles = []stagedFile{{"WinDivert.dll", dll}, {"WinDivert64.sys", sys64}}
