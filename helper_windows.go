//go:build 386 || amd64

package windivert

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

var (
	procWinDivertHelperHashPacket    = modwindivert.NewProc("WinDivertHelperHashPacket")
	procWinDivertHelperCalcChecksums = modwindivert.NewProc("WinDivertHelperCalcChecksums")
	procWinDivertHelperCompileFilter = modwindivert.NewProc("WinDivertHelperCompileFilter")
	procWinDivertHelperEvalFilter    = modwindivert.NewProc("WinDivertHelperEvalFilter")
	procWinDivertHelperFormatFilter  = modwindivert.NewProc("WinDivertHelperFormatFilter")
)

const (
	// objectMaxLen is WINDIVERT_OBJECT_MAXLEN, the size of the largest compiled filter with its terminating NUL.
	objectMaxLen = 8 + 4 + 2 + 256*(1+1+2+2+4*7+3+3) + 1
	// textMaxLen is where the buffer for a text the DLL writes stops growing.
	textMaxLen = 1 << 20
)

func hashPacket(packet []byte, seed uint64) uint64 {
	proc, err := procWinDivertHelperHashPacket.address()
	if err != nil {
		return 0
	}
	return callHashPacket(proc, slicePtr(packet), uintLen(len(packet)), seed)
}

func calcChecksums(packet []byte, addr *Address, flags uint64) error {
	proc, err := procWinDivertHelperCalcChecksums.address()
	if err != nil {
		return err
	}
	r1, e1 := callCalcChecksums(proc, slicePtr(packet), uintLen(len(packet)), addr, flags)
	if uint32(r1) == 0 {
		return errnoErr(e1)
	}
	return nil
}

func compileFilter(filter string, layer Layer) (object string, err error) {
	filter0, err := windows.BytePtrFromString(filter)
	if err != nil {
		return "", err
	}
	proc, err := procWinDivertHelperCompileFilter.address()
	if err != nil {
		return "", err
	}
	for size := objectMaxLen; ; size *= 2 {
		buf := make([]byte, size)
		var (
			errStr *byte
			errPos uint32
		)
		r1, _, e1 := syscall.SyscallN(proc, uintptr(unsafe.Pointer(filter0)), uintptr(layer), uintptr(unsafe.Pointer(&buf[0])),
			uintptr(len(buf)), uintptr(unsafe.Pointer(&errStr)), uintptr(unsafe.Pointer(&errPos)))
		switch {
		case uint32(r1) != 0:
			return windows.ByteSliceToString(buf), nil
		case e1 == windows.ERROR_INSUFFICIENT_BUFFER:
			// Not for a WinDivert that keeps to objectMaxLen.
			if size >= textMaxLen {
				return "", e1
			}
		case errStr != nil:
			// The DLL names what is wrong with the filter, in a string constant of its own. The last error tells nothing
			// then: it is the one of the DLL's attempt to read a token as an address, if any.
			return "", &FilterError{Pos: int(errPos), Msg: windows.BytePtrToString(errStr)}
		default:
			return "", errnoErr(e1)
		}
	}
}

func evalFilter(filter string, packet []byte, addr *Address) (bool, error) {
	filter0, err := windows.BytePtrFromString(filter)
	if err != nil {
		return false, err
	}
	proc, err := procWinDivertHelperEvalFilter.address()
	if err != nil {
		return false, err
	}
	p := slicePtr(packet)
	r1, _, e1 := syscall.SyscallN(proc, uintptr(unsafe.Pointer(filter0)), uintptr(p), uintLen(len(packet)), uintptr(unsafe.Pointer(addr)))
	if uint32(r1) == 0 {
		// The DLL returns FALSE for no match too, with no last error.
		if e1 == 0 {
			return false, nil
		}
		return false, e1
	}
	return true, nil
}

func formatFilter(filter string, layer Layer) (string, error) {
	filter0, err := windows.BytePtrFromString(filter)
	if err != nil {
		return "", err
	}
	proc, err := procWinDivertHelperFormatFilter.address()
	if err != nil {
		return "", err
	}
	for size := 4096; ; size *= 2 {
		buf := make([]byte, size)
		r1, _, e1 := syscall.SyscallN(proc, uintptr(unsafe.Pointer(filter0)), uintptr(layer), uintptr(unsafe.Pointer(&buf[0])), uintptr(len(buf)))
		switch {
		case uint32(r1) != 0:
			return windows.ByteSliceToString(buf), nil
		case e1 == windows.ERROR_INSUFFICIENT_BUFFER && size < textMaxLen:
		default:
			return "", errnoErr(e1)
		}
	}
}
