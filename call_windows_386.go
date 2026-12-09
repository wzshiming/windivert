package windivert

import (
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The calls of the DLL's functions that take or return a UINT64, which on 386 is two words, the low one first, as an
// argument and EDX:EAX as a result. Each converts its pointers to uintptr in the call itself, which keeps what they
// point to alive and in place until the call returns.

func callOpen(proc uintptr, filter *byte, layer Layer, priority int16, flags uint64) (uintptr, syscall.Errno) {
	r1, _, e1 := syscall.SyscallN(proc, uintptr(unsafe.Pointer(filter)), uintptr(layer), uintptr(priority), uintptr(flags), uintptr(flags>>32))
	return r1, e1
}

func callRecvEx(proc, handle uintptr, packet unsafe.Pointer, packetLen uintptr, recvLen *uint32, flags uint64, addr unsafe.Pointer, addrLen *uint32, overlapped *windows.Overlapped) (uintptr, syscall.Errno) {
	r1, _, e1 := syscall.SyscallN(proc, handle, uintptr(packet), packetLen, uintptr(unsafe.Pointer(recvLen)), uintptr(flags), uintptr(flags>>32),
		uintptr(addr), uintptr(unsafe.Pointer(addrLen)), uintptr(unsafe.Pointer(overlapped)))
	return r1, e1
}

func callSendEx(proc, handle uintptr, packet unsafe.Pointer, packetLen uintptr, sendLen *uint32, flags uint64, addr unsafe.Pointer, addrLen uintptr, overlapped *windows.Overlapped) (uintptr, syscall.Errno) {
	r1, _, e1 := syscall.SyscallN(proc, handle, uintptr(packet), packetLen, uintptr(unsafe.Pointer(sendLen)), uintptr(flags), uintptr(flags>>32),
		uintptr(addr), addrLen, uintptr(unsafe.Pointer(overlapped)))
	return r1, e1
}

func callSetParam(proc, handle uintptr, param Param, value uint64) (uintptr, syscall.Errno) {
	r1, _, e1 := syscall.SyscallN(proc, handle, uintptr(param), uintptr(value), uintptr(value>>32))
	return r1, e1
}

func callHashPacket(proc uintptr, packet unsafe.Pointer, packetLen uintptr, seed uint64) uint64 {
	r1, r2, _ := syscall.SyscallN(proc, uintptr(packet), packetLen, uintptr(seed), uintptr(seed>>32))
	return uint64(r2)<<32 | uint64(r1)
}

func callCalcChecksums(proc uintptr, packet unsafe.Pointer, packetLen uintptr, addr *Address, flags uint64) (uintptr, syscall.Errno) {
	r1, _, e1 := syscall.SyscallN(proc, uintptr(packet), packetLen, uintptr(unsafe.Pointer(addr)), uintptr(flags), uintptr(flags>>32))
	return r1, e1
}
