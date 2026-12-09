//go:build !windows || !(386 || amd64)

package windivert

import (
	"errors"
	"fmt"
	"runtime"
)

// errUnsupported is the error of every function that needs WinDivert on a platform it is not built for.
var errUnsupported = fmt.Errorf("windivert: no WinDivert for %s/%s: %w", runtime.GOOS, runtime.GOARCH, errors.ErrUnsupported)

// The functions of this file are those of windivert.go, which documents them, where WinDivert is not. No handle is
// ever open there, which leaves Close nothing to do.

func open(string, Layer, int16, uint64) (*Handle, error) { return nil, errUnsupported }

func (h *Handle) recv([]byte, *Address) (int, error) { return 0, errUnsupported }

func (h *Handle) recvEx([]byte, *uint32, uint64, []Address, *uint32, *Overlapped) error {
	return errUnsupported
}

func (h *Handle) send([]byte, *Address) (int, error) { return 0, errUnsupported }

func (h *Handle) sendEx([]byte, *uint32, uint64, []Address, *Overlapped) error { return errUnsupported }

func (h *Handle) shutdown(Shutdown) error { return errUnsupported }

func (h *Handle) close() error { return nil }

func (h *Handle) setParam(Param, uint64) error { return errUnsupported }

func (h *Handle) getParam(Param) (uint64, error) { return 0, errUnsupported }

func hashPacket([]byte, uint64) uint64 { return 0 }

func calcChecksums([]byte, *Address, uint64) error { return errUnsupported }

func compileFilter(string, Layer) (string, error) { return "", errUnsupported }

func evalFilter(string, []byte, *Address) (bool, error) { return false, errUnsupported }

func formatFilter(string, Layer) (string, error) { return "", errUnsupported }
