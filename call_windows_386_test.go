package windivert

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/windows"
)

// ttFailCode returns the code of a function that sets the last error to err and returns ret, whatever it is called
// with, leaving its arguments to the caller as a cdecl function does: the last error is at 0x34 of the thread's TEB,
// which FS points to.
func ttFailCode(ret uintptr, err syscall.Errno) []byte {
	code := []byte{0x64, 0xc7, 0x05, 0x34, 0, 0, 0} // mov dword ptr fs:[0x34], err
	code = binary.LittleEndian.AppendUint32(code, uint32(err))
	code = append(code, 0xb8) // mov eax, ret
	code = binary.LittleEndian.AppendUint32(code, uint32(ret))
	return append(code, 0xc3) // ret
}

// ttCall64 calls proc, a function of the DLL that takes a UINT64 and returns one.
func ttCall64(proc uintptr, x uint64) uint64 {
	r1, r2, _ := syscall.SyscallN(proc, uintptr(x), uintptr(x>>32))
	return uint64(r2)<<32 | uint64(r1)
}

// The stubs below are callbacks that take the place of the DLL's functions with a UINT64 argument, which is two words,
// the low one first.

func ttOpenStub(fn func(filter *byte, layer, priority uintptr, flags uint64) uintptr) any {
	return func(filter *byte, layer, priority, lo, hi uintptr) uintptr {
		return fn(filter, layer, priority, uint64(hi)<<32|uint64(lo))
	}
}

func ttRecvExStub(fn func(handle uintptr, packet *byte, packetLen uintptr, recvLen *uint32, flags uint64, addr *Address, addrLen *uint32, overlapped *windows.Overlapped) uintptr) any {
	return func(handle uintptr, packet *byte, packetLen uintptr, recvLen *uint32, lo, hi uintptr, addr *Address, addrLen *uint32, overlapped *windows.Overlapped) uintptr {
		return fn(handle, packet, packetLen, recvLen, uint64(hi)<<32|uint64(lo), addr, addrLen, overlapped)
	}
}

func ttSendExStub(fn func(handle uintptr, packet *byte, packetLen uintptr, sendLen *uint32, flags uint64, addr *Address, addrLen uintptr, overlapped *windows.Overlapped) uintptr) any {
	return func(handle uintptr, packet *byte, packetLen uintptr, sendLen *uint32, lo, hi uintptr, addr *Address, addrLen uintptr, overlapped *windows.Overlapped) uintptr {
		return fn(handle, packet, packetLen, sendLen, uint64(hi)<<32|uint64(lo), addr, addrLen, overlapped)
	}
}

func ttSetParamStub(fn func(handle, param uintptr, value uint64) uintptr) any {
	return func(handle, param, lo, hi uintptr) uintptr {
		return fn(handle, param, uint64(hi)<<32|uint64(lo))
	}
}

func ttCalcChecksumsStub(fn func(packet *byte, packetLen uintptr, addr *Address, flags uint64) uintptr) any {
	return func(packet *byte, packetLen uintptr, addr *Address, lo, hi uintptr) uintptr {
		return fn(packet, packetLen, addr, uint64(hi)<<32|uint64(lo))
	}
}
