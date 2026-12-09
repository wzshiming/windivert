# windivert

A Go binding for [WinDivert](https://reqrypt.org/windivert.html) with the official `WinDivert.dll` and driver embedded: no WinDivert files need to ship beside your program.

```sh
go get github.com/wzshiming/windivert
```

## Usage

```go
h, err := windivert.Open("outbound and udp.DstPort == 53", windivert.LayerNetwork, 0, 0)
if err != nil {
	return err
}
defer h.Close()

packet := make([]byte, windivert.MTUMax)
var addr windivert.Address
for {
	n, err := h.Recv(packet, &addr)
	if err != nil {
		return err // windows.ERROR_NO_DATA once h is shut down or closed
	}
	// packet[:n] is a raw IPv4 or IPv6 packet. After changing it,
	// call windivert.HelperCalcChecksums(packet[:n], &addr, 0).
	if _, err := h.Send(packet[:n], &addr); err != nil {
		return err
	}
}
```

On first use the DLL and driver are written to `os.TempDir()/windivert-<version>-<hash>`, verified against the embedded bytes, and loaded from there. Opening a handle needs an elevated process; WinDivert installs its driver on the first `Open`.

## API

Names follow `windivert.h`: `WinDivertXxx` → `Xxx` (methods of `*Handle` when they take a handle), `WINDIVERT_FOO_BAR` → `FooBar`.

| `windivert.h` | Go |
| --- | --- |
| `WinDivertOpen` | `Open(filter, layer, priority, flags) (*Handle, error)` |
| `WinDivertRecv`, `RecvEx` | `(*Handle).Recv`, `RecvEx` |
| `WinDivertSend`, `SendEx` | `(*Handle).Send`, `SendEx` |
| `WinDivertShutdown`, `Close` | `(*Handle).Shutdown`, `Close` |
| `WinDivertSetParam`, `GetParam` | `(*Handle).SetParam`, `GetParam` |
| `WinDivertHelperCalcChecksums` | `HelperCalcChecksums` |
| `WinDivertHelperCompileFilter`, `EvalFilter`, `FormatFilter` | `HelperCompileFilter`, `HelperEvalFilter`, `HelperFormatFilter` |
| `WinDivertHelperHashPacket` | `HelperHashPacket` |
| `WINDIVERT_ADDRESS` | `Address`, with methods for its bit fields and `Network`/`Flow`/`Socket`/`Reflect` for its union |

Left out, because Go already does them: packet parsing and header structs (use `golang.org/x/net/ipv4`/`ipv6` or similar), `DecrementTTL`, byte order helpers (`encoding/binary`), address parsing and formatting (`net/netip`).

Differences from C:

- Errors are returned, never panicked; a failure to load the DLL is returned by the call and retried on the next one.
- `Close` is idempotent and safe to call concurrently; it shuts the handle down first so blocked `Recv` calls return.
- `Recv` into a too-small buffer returns `len(packet)` and `windows.ERROR_INSUFFICIENT_BUFFER`.
- `HelperCompileFilter` reports a bad filter as `*FilterError` with its position.
- With overlapped I/O, buffers passed to `RecvEx`/`SendEx` must stay alive until completion.

## Platforms

WinDivert is built for `windows/386` and `windows/amd64`. The package builds everywhere else too, embeds nothing there, and its functions return an error matching `errors.ErrUnsupported`.

## Embedded files

Unmodified files from WinDivert 2.2.2, release <https://github.com/basil00/WinDivert/releases/download/v2.2.2/WinDivert-2.2.2-A.zip> (SHA-256 `63cb41763bb4b20f600b6de04e991a9c2be73279e317d4d82f237b150c5f3f15`).

| GOARCH | File | SHA-256 |
| --- | --- | --- |
| `amd64` | [embedded/x64/WinDivert.dll](embedded/x64/WinDivert.dll) | `c1e060ee19444a259b2162f8af0f3fe8c4428a1c6f694dce20de194ac8d7d9a2` |
| `amd64` | [embedded/x64/WinDivert64.sys](embedded/x64/WinDivert64.sys) | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |
| `386` | [embedded/x86/WinDivert.dll](embedded/x86/WinDivert.dll) | `a321649090c21aaa7529ce5d019d242b1d5f2a2aff04bc3224db409641604a83` |
| `386` | [embedded/x86/WinDivert32.sys](embedded/x86/WinDivert32.sys) | `2f43f4251be4d72dd56c91bf6cce475d379eb9ba6c4dda2be3022ea633d5e807` |
| `386` | [embedded/x86/WinDivert64.sys](embedded/x86/WinDivert64.sys) | `8da085332782708d8767bcace5327a6ec7283c17cfb85e40b03cd2323a90ddc2` |
| | [embedded/LICENSE](embedded/LICENSE) | `14a0cb5214d536e4fdae6aa3f5696f981eeda106cd026e9794bba489ee79d628` |

To update, put the new release and its SHA-256 in [generate.go](generate.go), run `go generate`, and update this table; `go test` checks it.

## Tests

```sh
go test ./...
WINDIVERT_E2E=1 go test -run '^TestE2E' .  # elevated; installs the driver
```

## License

Go code: MIT, see [LICENSE](LICENSE). WinDivert binaries: LGPLv3 or GPLv2, see [embedded/LICENSE](embedded/LICENSE); programs importing this package distribute them.
