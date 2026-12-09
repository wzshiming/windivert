//go:build !windows

package windivert

// Overlapped is the OVERLAPPED of a RecvEx or SendEx that does not block. On Windows it is windows.Overlapped; the
// other systems have it, with the same fields, only so that a call that names it builds there.
type Overlapped struct {
	Internal     uintptr
	InternalHigh uintptr
	Offset       uint32
	OffsetHigh   uint32
	HEvent       uintptr
}

// Handle returns the handle WinDivertOpen returned, a windows.Handle on Windows. There is none on another system, so
// that it is 0.
func (h *Handle) Handle() uintptr {
	return 0
}
