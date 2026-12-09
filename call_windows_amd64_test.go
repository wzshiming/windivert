package windivert

import (
	"encoding/binary"
	"syscall"

	"golang.org/x/sys/windows"
)

// ttFailCode returns the code of a function that sets the last error to err and returns ret, whatever it is called
// with: the last error is at 0x68 of the thread's TEB, which GS points to.
func ttFailCode(ret uintptr, err syscall.Errno) []byte {
	code := []byte{0x65, 0xc7, 0x04, 0x25, 0x68, 0, 0, 0} // mov dword ptr gs:[0x68], err
	code = binary.LittleEndian.AppendUint32(code, uint32(err))
	code = append(code, 0x48, 0xb8) // mov rax, ret
	code = binary.LittleEndian.AppendUint64(code, uint64(ret))
	return append(code, 0xc3) // ret
}

// ttCall64 calls proc, a function of the DLL that takes a UINT64 and returns one.
func ttCall64(proc uintptr, x uint64) uint64 {
	r1, _, _ := syscall.SyscallN(proc, uintptr(x))
	return uint64(r1)
}

// The stubs below are callbacks that take the place of the DLL's functions with a UINT64 argument, which is one word.

func ttOpenStub(fn func(filter *byte, layer, priority uintptr, flags uint64) uintptr) any {
	return func(filter *byte, layer, priority, flags uintptr) uintptr {
		return fn(filter, layer, priority, uint64(flags))
	}
}

func ttRecvExStub(fn func(handle uintptr, packet *byte, packetLen uintptr, recvLen *uint32, flags uint64, addr *Address, addrLen *uint32, overlapped *windows.Overlapped) uintptr) any {
	return func(handle uintptr, packet *byte, packetLen uintptr, recvLen *uint32, flags uintptr, addr *Address, addrLen *uint32, overlapped *windows.Overlapped) uintptr {
		return fn(handle, packet, packetLen, recvLen, uint64(flags), addr, addrLen, overlapped)
	}
}

func ttSendExStub(fn func(handle uintptr, packet *byte, packetLen uintptr, sendLen *uint32, flags uint64, addr *Address, addrLen uintptr, overlapped *windows.Overlapped) uintptr) any {
	return func(handle uintptr, packet *byte, packetLen uintptr, sendLen *uint32, flags uintptr, addr *Address, addrLen uintptr, overlapped *windows.Overlapped) uintptr {
		return fn(handle, packet, packetLen, sendLen, uint64(flags), addr, addrLen, overlapped)
	}
}

func ttSetParamStub(fn func(handle, param uintptr, value uint64) uintptr) any {
	return func(handle, param, value uintptr) uintptr {
		return fn(handle, param, uint64(value))
	}
}

func ttCalcChecksumsStub(fn func(packet *byte, packetLen uintptr, addr *Address, flags uint64) uintptr) any {
	return func(packet *byte, packetLen uintptr, addr *Address, flags uintptr) uintptr {
		return fn(packet, packetLen, addr, uint64(flags))
	}
}
