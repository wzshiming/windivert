//go:build 386 || amd64

package windivert

import (
	"math"
	"runtime"
	"syscall"
	"unsafe"

	"golang.org/x/sys/windows"
)

// The functions of this file are those of windivert.go, which documents them, where WinDivert is.

var (
	modwindivert          = newLazyDLL("WinDivert.dll", stagedFiles)
	procWinDivertOpen     = modwindivert.NewProc("WinDivertOpen")
	procWinDivertRecv     = modwindivert.NewProc("WinDivertRecv")
	procWinDivertRecvEx   = modwindivert.NewProc("WinDivertRecvEx")
	procWinDivertSend     = modwindivert.NewProc("WinDivertSend")
	procWinDivertSendEx   = modwindivert.NewProc("WinDivertSendEx")
	procWinDivertShutdown = modwindivert.NewProc("WinDivertShutdown")
	procWinDivertClose    = modwindivert.NewProc("WinDivertClose")
	procWinDivertSetParam = modwindivert.NewProc("WinDivertSetParam")
	procWinDivertGetParam = modwindivert.NewProc("WinDivertGetParam")
)

// addressSize is sizeof(WINDIVERT_ADDRESS), the unit of the address lengths of RecvEx and SendEx.
const addressSize = unsafe.Sizeof(Address{})

// errnoErr returns e, the last error of a failed DLL call, or syscall.EINVAL if the DLL set none, as mkwinsyscall does.
func errnoErr(e syscall.Errno) error {
	if e == 0 {
		return syscall.EINVAL
	}
	return e
}

// slicePtr returns the address of the first element of s, or nil for an empty s: the DLL wants NULL for no data.
func slicePtr[T any](s []T) unsafe.Pointer {
	if len(s) == 0 {
		return nil
	}
	return unsafe.Pointer(unsafe.SliceData(s))
}

// uintLen returns the length n as the UINT the DLL takes.
func uintLen(n int) uintptr {
	return uintptr(min(uint64(n), math.MaxUint32))
}

var (
	alwaysFalse bool
	escapeSink  any
)

// escape makes the compiler allocate what x points to on the heap, where it stays in place, as internal/abi.Escape
// does: memory the driver writes to after a call has returned must not be on a goroutine's stack, which moves.
func escape[T any](x T) T {
	if alwaysFalse {
		escapeSink = x
	}
	return x
}

// use returns the handle, which then stays open until done is called. ok is false for a closed, zero or nil Handle.
func (h *Handle) use() (handle uintptr, ok bool) {
	if h == nil {
		return 0, false
	}
	h.mu.RLock()
	if handle = h.handle.Load(); handle == 0 {
		h.mu.RUnlock()
		return 0, false
	}
	return handle, true
}

func (h *Handle) done() {
	h.mu.RUnlock()
}

func closeHandle(h *Handle) {
	h.close()
}

func open(filter string, layer Layer, priority int16, flags uint64) (*Handle, error) {
	filter0, err := windows.BytePtrFromString(filter)
	if err != nil {
		return nil, err
	}
	proc, err := procWinDivertOpen.address()
	if err != nil {
		return nil, err
	}
	r0, e1 := callOpen(proc, filter0, layer, priority, flags)
	// The DLL returns INVALID_HANDLE_VALUE on failure, but FALSE when it is out of memory.
	if r0 == 0 || r0 == ^uintptr(0) {
		return nil, errnoErr(e1)
	}
	h := new(Handle)
	h.handle.Store(r0)
	runtime.SetFinalizer(h, closeHandle)
	return h, nil
}

func (h *Handle) recv(packet []byte, addr *Address) (int, error) {
	handle, ok := h.use()
	if !ok {
		return 0, windows.ERROR_INVALID_HANDLE
	}
	defer h.done()
	proc, err := procWinDivertRecv.address()
	if err != nil {
		return 0, err
	}
	var recvLen uint32
	p := slicePtr(packet)
	r1, _, e1 := syscall.SyscallN(proc, handle, uintptr(p), uintLen(len(packet)), uintptr(unsafe.Pointer(&recvLen)), uintptr(unsafe.Pointer(addr)))
	if uint32(r1) == 0 {
		// The DLL reports no length with an error, but the driver has filled packet with the start of a longer one.
		if e1 == windows.ERROR_INSUFFICIENT_BUFFER {
			return len(packet), e1
		}
		return 0, errnoErr(e1)
	}
	return int(recvLen), nil
}

func (h *Handle) recvEx(packet []byte, recvLen *uint32, flags uint64, addrs []Address, addrLen *uint32, overlapped *windows.Overlapped) error {
	handle, ok := h.use()
	if !ok {
		return windows.ERROR_INVALID_HANDLE
	}
	defer h.done()
	proc, err := procWinDivertRecvEx.address()
	if err != nil {
		return err
	}
	packet, recvLen, addrs, addrLen, overlapped = escape(packet), escape(recvLen), escape(addrs), escape(addrLen), escape(overlapped)
	if len(addrs) > BatchMax {
		addrs = addrs[:BatchMax]
	}
	if addrLen != nil {
		*addrLen = uint32(uintptr(len(addrs)) * addressSize)
	}
	r1, e1 := callRecvEx(proc, handle, slicePtr(packet), uintLen(len(packet)), recvLen, flags, slicePtr(addrs), addrLen, overlapped)
	if uint32(r1) == 0 {
		return errnoErr(e1)
	}
	return nil
}

func (h *Handle) send(packet []byte, addr *Address) (int, error) {
	handle, ok := h.use()
	if !ok {
		return 0, windows.ERROR_INVALID_HANDLE
	}
	defer h.done()
	proc, err := procWinDivertSend.address()
	if err != nil {
		return 0, err
	}
	var sendLen uint32
	p := slicePtr(packet)
	r1, _, e1 := syscall.SyscallN(proc, handle, uintptr(p), uintLen(len(packet)), uintptr(unsafe.Pointer(&sendLen)), uintptr(unsafe.Pointer(addr)))
	if uint32(r1) == 0 {
		return 0, errnoErr(e1)
	}
	return int(sendLen), nil
}

func (h *Handle) sendEx(packet []byte, sendLen *uint32, flags uint64, addrs []Address, overlapped *windows.Overlapped) error {
	handle, ok := h.use()
	if !ok {
		return windows.ERROR_INVALID_HANDLE
	}
	defer h.done()
	proc, err := procWinDivertSendEx.address()
	if err != nil {
		return err
	}
	packet, sendLen, addrs, overlapped = escape(packet), escape(sendLen), escape(addrs), escape(overlapped)
	if len(addrs) > BatchMax {
		addrs = addrs[:BatchMax]
	}
	r1, e1 := callSendEx(proc, handle, slicePtr(packet), uintLen(len(packet)), sendLen, flags, slicePtr(addrs), uintptr(len(addrs))*addressSize, overlapped)
	if uint32(r1) == 0 {
		return errnoErr(e1)
	}
	return nil
}

func (h *Handle) shutdown(how Shutdown) error {
	handle, ok := h.use()
	if !ok {
		return windows.ERROR_INVALID_HANDLE
	}
	defer h.done()
	proc, err := procWinDivertShutdown.address()
	if err != nil {
		return err
	}
	r1, _, e1 := syscall.SyscallN(proc, handle, uintptr(how))
	if uint32(r1) == 0 {
		return errnoErr(e1)
	}
	return nil
}

func (h *Handle) close() error {
	if h == nil || h.handle.Load() == 0 {
		return nil
	}
	shutdown, err := procWinDivertShutdown.address()
	if err != nil {
		return err
	}
	closeProc, err := procWinDivertClose.address()
	if err != nil {
		return err
	}
	handle := h.handle.Swap(0)
	if handle == 0 {
		return nil
	}
	// The calls in progress still hold the handle; this one makes the driver complete them.
	syscall.SyscallN(shutdown, handle, uintptr(ShutdownBoth))
	h.mu.Lock()
	defer h.mu.Unlock()
	r1, _, e1 := syscall.SyscallN(closeProc, handle)
	if uint32(r1) == 0 {
		return errnoErr(e1)
	}
	return nil
}

func (h *Handle) setParam(param Param, value uint64) error {
	handle, ok := h.use()
	if !ok {
		return windows.ERROR_INVALID_HANDLE
	}
	defer h.done()
	proc, err := procWinDivertSetParam.address()
	if err != nil {
		return err
	}
	r1, e1 := callSetParam(proc, handle, param, value)
	if uint32(r1) == 0 {
		return errnoErr(e1)
	}
	return nil
}

func (h *Handle) getParam(param Param) (uint64, error) {
	handle, ok := h.use()
	if !ok {
		return 0, windows.ERROR_INVALID_HANDLE
	}
	defer h.done()
	proc, err := procWinDivertGetParam.address()
	if err != nil {
		return 0, err
	}
	var value uint64
	r1, _, e1 := syscall.SyscallN(proc, handle, uintptr(param), uintptr(unsafe.Pointer(&value)))
	if uint32(r1) == 0 {
		return 0, errnoErr(e1)
	}
	return value, nil
}
