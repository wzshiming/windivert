//go:build !windows || !(386 || amd64)

package windivert

import (
	"errors"
	"runtime"
	"strings"
	"testing"
)

func TestEveryFunctionThatNeedsWinDivertIsUnsupported(t *testing.T) {
	opened, openErr := Open("true", LayerNetwork, 0, 0)
	if opened != nil {
		t.Errorf("Open = %v, want no handle", opened)
	}
	object, compileErr := HelperCompileFilter("true", LayerNetwork)
	match, evalErr := HelperEvalFilter("true", make([]byte, 20), new(Address))
	text, formatErr := HelperFormatFilter("true", LayerNetwork)
	if object != "" || match || text != "" {
		t.Errorf("the filter helpers return %q, %v and %q; want nothing", object, match, text)
	}
	errs := map[string]error{
		"Open":                openErr,
		"HelperCalcChecksums": HelperCalcChecksums(make([]byte, 20), new(Address), 0),
		"HelperCompileFilter": compileErr,
		"HelperEvalFilter":    evalErr,
		"HelperFormatFilter":  formatErr,
	}
	// No handle is ever open: each of these is as good as any.
	for name, h := range map[string]*Handle{"nil": nil, "zero": new(Handle), "of a failed Open": opened} {
		var n, addrLen uint32
		recvLen, recvErr := h.Recv(make([]byte, 1), new(Address))
		sendLen, sendErr := h.Send(make([]byte, 1), new(Address))
		value, getErr := h.GetParam(ParamQueueLength)
		if recvLen != 0 || sendLen != 0 || value != 0 {
			t.Errorf("a %s Handle: Recv, Send and GetParam return %d, %d and %d; want 0", name, recvLen, sendLen, value)
		}
		errs[name+" Handle: Recv"] = recvErr
		errs[name+" Handle: RecvEx"] = h.RecvEx(make([]byte, 1), &n, 0, make([]Address, 1), &addrLen, nil)
		errs[name+" Handle: RecvEx with an Overlapped"] = h.RecvEx(make([]byte, 1), &n, 0, make([]Address, 1), &addrLen, new(Overlapped))
		errs[name+" Handle: Send"] = sendErr
		errs[name+" Handle: SendEx"] = h.SendEx(make([]byte, 1), &n, 0, make([]Address, 1), nil)
		errs[name+" Handle: SendEx with an Overlapped"] = h.SendEx(make([]byte, 1), &n, 0, make([]Address, 1), new(Overlapped))
		errs[name+" Handle: Shutdown"] = h.Shutdown(ShutdownBoth)
		errs[name+" Handle: SetParam"] = h.SetParam(ParamQueueLength, 1)
		errs[name+" Handle: GetParam"] = getErr
		if n != 0 || addrLen != 0 {
			t.Errorf("a %s Handle: RecvEx and SendEx set the lengths %d and %d, want them left alone", name, n, addrLen)
		}
		// There is nothing to close, as for a handle that is closed already.
		for i := range 2 {
			if err := h.Close(); err != nil {
				t.Errorf("a %s Handle: Close #%d = %v, want nil", name, i+1, err)
			}
		}
		if raw := h.Handle(); raw != 0 {
			t.Errorf("a %s Handle: Handle = %#x, want 0", name, raw)
		}
	}
	if len(errs) != 5+3*9 {
		t.Errorf("%d entries were called, want %d", len(errs), 5+3*9)
	}
	platform := runtime.GOOS + "/" + runtime.GOARCH
	for name, err := range errs {
		if !errors.Is(err, errors.ErrUnsupported) || !strings.Contains(err.Error(), platform) {
			t.Errorf("%s = %v, want an error that is errors.ErrUnsupported and names %s", name, err, platform)
		}
	}
	if hash := HelperHashPacket(make([]byte, 20), 1); hash != 0 {
		t.Errorf("HelperHashPacket = %#x, want 0", hash)
	}
	if got := Version(); got != version {
		t.Errorf("Version() = %q, want %q: it needs no WinDivert", got, version)
	}
}
