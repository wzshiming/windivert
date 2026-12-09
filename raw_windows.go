package windivert

import "golang.org/x/sys/windows"

// Overlapped is the OVERLAPPED of a RecvEx or SendEx that does not block. On Windows it is windows.Overlapped, under
// a name that the other systems have too.
type Overlapped = windows.Overlapped

// Handle returns the handle WinDivertOpen returned, for windows.GetOverlappedResult, windows.CancelIoEx and the like,
// or 0 for a closed, zero or nil Handle. It is valid until Close, which a Handle that is no longer referenced gets
// from its finalizer.
func (h *Handle) Handle() windows.Handle {
	if h == nil {
		return 0
	}
	return windows.Handle(h.handle.Load())
}
