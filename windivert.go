package windivert

import (
	"fmt"
	"sync"
	"sync/atomic"
)

// The functions of this file are the same on every platform. WinDivert is built for windows/386 and windows/amd64:
// there they call its DLL, and everywhere else each returns an error that is errors.ErrUnsupported.

// Handle is a WinDivert handle, as WinDivertOpen returns. Its methods may be called concurrently; they return
// windows.ERROR_INVALID_HANDLE once it is closed.
type Handle struct {
	// mu is held for reading by each call that hands handle to the DLL, and for writing by the Close that closes it,
	// so that no call uses the handle once it is closed.
	mu     sync.RWMutex
	handle atomic.Uintptr
}

// Open opens a WinDivert handle for the packets or events of layer that match filter, WinDivertOpen. priority, from
// PriorityLowest to PriorityHighest, orders the handles a packet passes through, and flags are Flag* values. Unless
// the WinDivert driver is running already it is installed first, which needs an elevated process.
//
// On a platform WinDivert is not built for, the error is one that is errors.ErrUnsupported.
func Open(filter string, layer Layer, priority int16, flags uint64) (*Handle, error) {
	return open(filter, layer, priority, flags)
}

// Recv receives one packet or event into packet and addr, WinDivertRecv, blocking until there is one, and returns the
// number of bytes written to packet. packet is empty for a layer that has no packet data, and addr may be nil. A
// packet that packet is too small for is cut short to fill it: the error is windows.ERROR_INSUFFICIENT_BUFFER then,
// and the number len(packet). Once the handle is shut down for receiving and its queue is empty, the error is
// windows.ERROR_NO_DATA.
func (h *Handle) Recv(packet []byte, addr *Address) (int, error) {
	return h.recv(packet, addr)
}

// RecvEx receives up to len(addrs) packets or events at once, at most BatchMax, into packet, one after the other,
// and their addresses into addrs, WinDivertRecvEx. flags is reserved and must be 0.
//
// recvLen, if not nil, receives the number of bytes written to packet, unless the call fails. addrLen, if not nil, is
// set to the size of addrs in bytes before the call and receives that of the addresses written, 80 bytes each; with a
// nil addrLen, one packet is received.
//
// With a nil overlapped the call blocks as Recv does. Otherwise it returns at once, with windows.ERROR_IO_PENDING if
// the operation has not completed, and the driver writes packet, addrs and *addrLen when it does: all of them and
// overlapped must stay referenced and untouched until then, also after the operation is cancelled or the handle
// closed. The operation's result is that of windows.GetOverlappedResult on Handle's handle.
func (h *Handle) RecvEx(packet []byte, recvLen *uint32, flags uint64, addrs []Address, addrLen *uint32, overlapped *Overlapped) error {
	return h.recvEx(packet, recvLen, flags, addrs, addrLen, overlapped)
}

// Send injects the packet in packet with the address addr, WinDivertSend, and returns the number of bytes sent.
func (h *Handle) Send(packet []byte, addr *Address) (int, error) {
	return h.send(packet, addr)
}

// SendEx injects the packets in packet, one after the other, with their addresses in addrs, at most BatchMax,
// WinDivertSendEx. flags is reserved and must be 0. sendLen, if not nil, receives the number of bytes sent.
//
// With a nil overlapped the call blocks as Send does. Otherwise it returns at once, with windows.ERROR_IO_PENDING if
// the operation has not completed: packet, addrs and overlapped must stay referenced and untouched until it has. The
// operation's result is that of windows.GetOverlappedResult on Handle's handle.
func (h *Handle) SendEx(packet []byte, sendLen *uint32, flags uint64, addrs []Address, overlapped *Overlapped) error {
	return h.sendEx(packet, sendLen, flags, addrs, overlapped)
}

// Shutdown stops the handle receiving, sending or both, WinDivertShutdown. After ShutdownRecv, packets already queued
// can still be received; then Recv returns windows.ERROR_NO_DATA, also to callers that are blocked in it.
func (h *Handle) Shutdown(how Shutdown) error {
	return h.shutdown(how)
}

// Close closes the handle, WinDivertClose. It first shuts the handle down, which makes calls blocked in Recv return
// windows.ERROR_NO_DATA, and waits for the calls in progress, so that none is left using a closed handle. It hands
// the handle to the DLL once; later calls, and those on a nil or zero Handle, return nil.
func (h *Handle) Close() error {
	return h.close()
}

// SetParam sets a parameter of the handle, WinDivertSetParam.
func (h *Handle) SetParam(param Param, value uint64) error {
	return h.setParam(param, value)
}

// GetParam returns a parameter of the handle, WinDivertGetParam.
func (h *Handle) GetParam(param Param) (uint64, error) {
	return h.getParam(param)
}

// HelperHashPacket returns a hash of the packet's addresses, ports and the like for seed,
// WinDivertHelperHashPacket. It is 0 for a packet the DLL cannot parse, if the DLL cannot be loaded, and on a platform
// WinDivert is not built for.
func HelperHashPacket(packet []byte, seed uint64) uint64 {
	return hashPacket(packet, seed)
}

// HelperCalcChecksums sets the checksums of the IPv4, ICMP, ICMPv6, TCP and UDP headers of packet, all but those that
// the HelperNo*Checksum values in flags leave out, WinDivertHelperCalcChecksums. If addr is not nil, its checksum
// flags are set for the checksums calculated. A packet that cannot be parsed, or is a fragment, fails with
// syscall.EINVAL.
func HelperCalcChecksums(packet []byte, addr *Address, flags uint64) error {
	return calcChecksums(packet, addr, flags)
}

// FilterError is the error of HelperCompileFilter for a filter that does not compile.
type FilterError struct {
	// Pos is where in the filter the error is, an offset in bytes.
	Pos int
	// Msg is the DLL's description of the error.
	Msg string
}

func (e *FilterError) Error() string {
	return fmt.Sprintf("windivert: invalid filter at offset %d: %s", e.Pos, e.Msg)
}

// HelperCompileFilter compiles filter for layer into the object representation, WinDivertHelperCompileFilter, which
// every function that takes a filter takes as one too, and evaluates faster. For a filter that does not compile, which
// Open only refuses with windows.ERROR_INVALID_PARAMETER, the error is a *FilterError.
func HelperCompileFilter(filter string, layer Layer) (object string, err error) {
	return compileFilter(filter, layer)
}

// HelperEvalFilter reports whether filter matches the packet or event that packet and addr are,
// WinDivertHelperEvalFilter. The layer, the event and the flags are those of addr, which must not be nil and must say
// whether packet is IPv6; for a layer without packet data, packet must be empty.
func HelperEvalFilter(filter string, packet []byte, addr *Address) (bool, error) {
	return evalFilter(filter, packet, addr)
}

// HelperFormatFilter returns filter, which may be an object HelperCompileFilter returned, as a filter in its
// normalized text form, WinDivertHelperFormatFilter.
func HelperFormatFilter(filter string, layer Layer) (string, error) {
	return formatFilter(filter, layer)
}
