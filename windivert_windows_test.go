//go:build 386 || amd64

package windivert

import (
	"bytes"
	"errors"
	"maps"
	"os"
	"os/exec"
	"runtime"
	"sync"
	"sync/atomic"
	"syscall"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"
)

// What the API has of golang.org/x/sys/windows, pinned at compile time: the rest is pinned on every platform.
var (
	_ func(*Handle) windows.Handle = (*Handle).Handle
	_ *windows.Overlapped          = (*Overlapped)(nil)
)

// ttHelperEnv makes the test binary run a helper test in a process of its own, where no other test has loaded the DLL.
const ttHelperEnv = "WINDIVERT_TEST_HELPER"

// ttRunHelper runs the helper test name in a process of its own and fails t unless it passes.
func ttRunHelper(t *testing.T, name string) {
	t.Helper()
	cmd := exec.Command(os.Args[0], "-test.run=^"+name+"$", "-test.v")
	cmd.Env = append(os.Environ(), ttHelperEnv+"=1")
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	if !bytes.Contains(out, []byte("--- PASS: "+name+" ")) {
		t.Errorf("%s did not pass:\n%s", name, out)
	}
}

// ttHandle returns a Handle holding handle, which no DLL returned.
func ttHandle(handle uintptr) *Handle {
	h := new(Handle)
	h.handle.Store(handle)
	return h
}

// ttCalls calls every method of h that hands its handle to the DLL, but Close, and returns their errors by name.
func ttCalls(h *Handle) map[string]error {
	var n, addrLen uint32
	_, recvErr := h.Recv(make([]byte, 1), new(Address))
	_, sendErr := h.Send(make([]byte, 1), new(Address))
	_, getErr := h.GetParam(ParamQueueLength)
	return map[string]error{
		"Recv":     recvErr,
		"RecvEx":   h.RecvEx(make([]byte, 1), &n, 0, make([]Address, 1), &addrLen, nil),
		"Send":     sendErr,
		"SendEx":   h.SendEx(make([]byte, 1), &n, 0, make([]Address, 1), nil),
		"Shutdown": h.Shutdown(ShutdownBoth),
		"SetParam": h.SetParam(ParamQueueLength, 1),
		"GetParam": getErr,
	}
}

// ttHelperCalls calls every helper that calls the DLL and returns an error, but HelperEvalFilter, and returns their
// errors by name.
func ttHelperCalls() map[string]error {
	_, compileErr := HelperCompileFilter("true", LayerNetwork)
	_, formatErr := HelperFormatFilter("true", LayerNetwork)
	return map[string]error{
		"HelperCalcChecksums": HelperCalcChecksums(make([]byte, 20), nil, 0),
		"HelperCompileFilter": compileErr,
		"HelperFormatFilter":  formatErr,
	}
}

// ttClosedHandle fails t unless h behaves as closed.
func ttClosedHandle(t *testing.T, name string, h *Handle) {
	t.Helper()
	for i := range 2 {
		if err := h.Close(); err != nil {
			t.Errorf("%s handle: Close #%d = %v, want nil", name, i+1, err)
		}
	}
	if handle := h.Handle(); handle != 0 {
		t.Errorf("%s handle: Handle = %#x, want 0", name, handle)
	}
	for method, err := range ttCalls(h) {
		if !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
			t.Errorf("%s handle: %s = %v, want ERROR_INVALID_HANDLE", name, method, err)
		}
	}
}

func TestLazyHelper(t *testing.T) {
	if os.Getenv(ttHelperEnv) != "1" {
		t.Skip("run by TestPackageInitAndVersionLoadNothing")
	}
	if modwindivert.module.Load() != 0 {
		t.Fatal("WinDivert.dll is loaded at package init")
	}
	if got := Version(); got != version {
		t.Errorf("Version() = %q, want %q", got, version)
	}
	for name, h := range map[string]*Handle{"nil": nil, "zero": new(Handle)} {
		ttClosedHandle(t, name, h)
	}
	if modwindivert.module.Load() != 0 {
		t.Error("Version or a nil or zero Handle loaded WinDivert.dll")
	}
	if _, err := os.Stat(stageDir(stagedFiles)); modwindivert.path != "" || modwindivert.held != nil {
		t.Errorf("the files of the DLL are staged at %q before it is used (the directory: %v)", modwindivert.path, err)
	}
}

func TestPackageInitAndVersionLoadNothing(t *testing.T) {
	ttRunHelper(t, "TestLazyHelper")
}

func TestInvalidImageHelper(t *testing.T) {
	if os.Getenv(ttHelperEnv) != "1" {
		t.Skip("run by TestEveryEntryReturnsAnErrorForAnInvalidImage")
	}
	// The process is the helper's own. What will not load is staged in a directory that goes with the test; the DLL,
	// which stays loaded, where it always is.
	temp, tmp := t.TempDir(), os.Getenv("TMP")
	os.Setenv("TMP", temp)
	modwindivert.files = []stagedFile{{"WinDivert.dll", []byte("not a PE image")}}
	h := ttHandle(1)
	for i := range 2 {
		_, openErr := Open("true", LayerNetwork, 0, 0)
		_, evalErr := HelperEvalFilter("true", make([]byte, 20), new(Address))
		errs := map[string]error{"Open": openErr, "Close": h.Close(), "HelperEvalFilter": evalErr}
		maps.Copy(errs, ttCalls(h))
		maps.Copy(errs, ttHelperCalls())
		if len(errs) != 13 {
			t.Errorf("call #%d: %d entries were called, want 13", i+1, len(errs))
		}
		for name, err := range errs {
			if err == nil || errors.Is(err, windows.ERROR_INVALID_HANDLE) || errors.Is(err, syscall.EINVAL) {
				t.Errorf("call #%d: %s = %v for an invalid image, want the error of loading it", i+1, name, err)
			}
		}
		if hash := HelperHashPacket(make([]byte, 20), 1); hash != 0 {
			t.Errorf("call #%d: HelperHashPacket = %#x for an invalid image, want 0", i+1, hash)
		}
		if h.Handle() != 1 {
			t.Errorf("call #%d: the handle is %#x after a Close that could not reach the DLL, want it kept", i+1, h.Handle())
		}
	}
	if modwindivert.module.Load() != 0 {
		t.Error("an invalid image left a module behind")
	}
	os.Setenv("TMP", tmp)
	modwindivert.files = stagedFiles
	if err := procWinDivertOpen.Find(); err != nil {
		t.Errorf("Find after the image was fixed = %v, want the failed load retried", err)
	}
	if got, err := HelperFormatFilter("true", LayerNetwork); got != "true" || err != nil {
		t.Errorf("HelperFormatFilter after the image was fixed = %q, %v", got, err)
	}
}

func TestEveryEntryReturnsAnErrorForAnInvalidImage(t *testing.T) {
	ttRunHelper(t, "TestInvalidImageHelper")
}

// ttStubFail makes p a function that returns ret with the last error err, as a failing function of the DLL does,
// until the test ends; err is 0 for one that sets none.
//
// The function is machine code, ttFailCode, and no callback: the last error a callback sets does not always last
// until the caller reads it, since the runtime may call Windows on the callback's way out, which sets it anew.
func ttStubFail(t *testing.T, p *lazyProc, ret uintptr, err syscall.Errno) {
	t.Helper()
	code := ttFailCode(ret, err)
	addr, allocErr := windows.VirtualAlloc(0, uintptr(len(code)), windows.MEM_COMMIT|windows.MEM_RESERVE, windows.PAGE_EXECUTE_READWRITE)
	if allocErr != nil {
		t.Fatal(allocErr)
	}
	t.Cleanup(func() { windows.VirtualFree(addr, 0, windows.MEM_RELEASE) })
	var written uintptr
	if err := windows.WriteProcessMemory(windows.CurrentProcess(), addr, &code[0], uintptr(len(code)), &written); err != nil || written != uintptr(len(code)) {
		t.Fatalf("writing the %d bytes of the function: %d written, %v", len(code), written, err)
	}
	old := p.addr.Load()
	p.addr.Store(addr)
	t.Cleanup(func() { p.addr.Store(old) })
}

// ttUseStack uses some n kilobytes of stack.
//
//go:noinline
func ttUseStack(n int) byte {
	var pad [1024]byte
	if n == 0 {
		return pad[0]
	}
	return ttUseStack(n-1) + pad[n%len(pad)]
}

// ttStub makes p call fn, a callback for windows.NewCallbackCDecl, until the test ends. What fn returns reaches the
// caller, a last error it sets may not: see ttStubFail.
func ttStub(t *testing.T, p *lazyProc, fn any) {
	t.Helper()
	// A stub gets pointers to variables on the stack of its caller, which the DLL would only write through. The
	// runtime does not adjust them on their way into the callback if the stack grows, and moves, right then, so the
	// stack is made large enough beforehand.
	ttUseStack(64)
	old := p.addr.Load()
	p.addr.Store(windows.NewCallbackCDecl(fn))
	t.Cleanup(func() { p.addr.Store(old) })
}

// ttStubClose makes closing a Handle not reach the DLL until the test ends, and counts in the returned counters the
// calls of WinDivertShutdown and WinDivertClose.
func ttStubClose(t *testing.T) (shutdowns, closes *atomic.Int32) {
	t.Helper()
	shutdowns, closes = new(atomic.Int32), new(atomic.Int32)
	ttStub(t, procWinDivertShutdown, func(uintptr) uintptr {
		shutdowns.Add(1)
		return 1
	})
	ttStub(t, procWinDivertClose, func(uintptr) uintptr {
		closes.Add(1)
		return 1
	})
	return shutdowns, closes
}

func TestDLLFailureWithoutALastErrorIsEINVAL(t *testing.T) {
	for _, p := range []*lazyProc{
		procWinDivertOpen, procWinDivertRecv, procWinDivertRecvEx, procWinDivertSend, procWinDivertSendEx, procWinDivertShutdown,
		procWinDivertClose, procWinDivertSetParam, procWinDivertGetParam, procWinDivertHelperCalcChecksums,
		procWinDivertHelperCompileFilter, procWinDivertHelperEvalFilter, procWinDivertHelperFormatFilter,
	} {
		ttStubFail(t, p, 0, 0)
	}
	h, openErr := Open("true", LayerNetwork, 0, 0)
	if h != nil {
		t.Errorf("Open = %v when the DLL fails, want no handle", h)
	}
	h = ttHandle(1)
	errs := map[string]error{"Open": openErr}
	maps.Copy(errs, ttCalls(h))
	maps.Copy(errs, ttHelperCalls())
	errs["Close"] = h.Close()
	if len(errs) != 12 {
		t.Errorf("%d entries were called, want 12", len(errs))
	}
	for name, err := range errs {
		if err == nil || errors.Is(err, windows.ERROR_SUCCESS) || !errors.Is(err, syscall.EINVAL) {
			t.Errorf("%s = %v when the DLL fails without a last error, want EINVAL", name, err)
		}
	}
	// A filter that does not match is no failure.
	if ok, err := HelperEvalFilter("true", make([]byte, 20), new(Address)); ok || err != nil {
		t.Errorf("HelperEvalFilter = %v, %v when the DLL returns FALSE without a last error; want false, nil", ok, err)
	}
}

func TestDLLFailureIsItsLastError(t *testing.T) {
	for _, p := range []*lazyProc{
		procWinDivertOpen, procWinDivertRecv, procWinDivertRecvEx, procWinDivertSend, procWinDivertSendEx, procWinDivertShutdown,
		procWinDivertClose, procWinDivertSetParam, procWinDivertGetParam, procWinDivertHelperCalcChecksums,
		procWinDivertHelperCompileFilter, procWinDivertHelperEvalFilter, procWinDivertHelperFormatFilter,
	} {
		ttStubFail(t, p, 0, windows.ERROR_ACCESS_DENIED)
	}
	_, openErr := Open("true", LayerNetwork, 0, 0)
	_, evalErr := HelperEvalFilter("true", make([]byte, 20), new(Address))
	h := ttHandle(1)
	errs := map[string]error{"Open": openErr, "HelperEvalFilter": evalErr}
	maps.Copy(errs, ttCalls(h))
	maps.Copy(errs, ttHelperCalls())
	errs["Close"] = h.Close()
	for name, err := range errs {
		if err != windows.ERROR_ACCESS_DENIED {
			t.Errorf("%s = %v when the DLL fails with ERROR_ACCESS_DENIED, want that", name, err)
		}
	}
}

func TestOpenFailsForEitherValueTheDLLReturns(t *testing.T) {
	for name, value := range map[string]uintptr{"INVALID_HANDLE_VALUE": ^uintptr(0), "FALSE": 0} {
		t.Run(name, func(t *testing.T) {
			ttStubFail(t, procWinDivertOpen, value, windows.ERROR_NOT_ENOUGH_MEMORY)
			if h, err := Open("true", LayerNetwork, 0, 0); h != nil || err != windows.ERROR_NOT_ENOUGH_MEMORY {
				t.Errorf("Open = %v, %v; want nil, ERROR_NOT_ENOUGH_MEMORY", h, err)
			}
		})
	}
}

// The DLL checks what it is asked to open before it looks for its driver, so that none of this needs one.
func TestOpenRefusesWhatTheDLLDoes(t *testing.T) {
	for name, open := range map[string]func() (*Handle, error){
		"a filter that does not compile": func() (*Handle, error) { return Open("tcp.DstPort ==", LayerNetwork, 0, FlagSniff) },
		"a filter of another layer":      func() (*Handle, error) { return Open("tcp.DstPort == 80", LayerReflect, 0, FlagSniff) },
		"no layer":                       func() (*Handle, error) { return Open("false", LayerReflect+1, 0, FlagSniff) },
		"a priority over the highest":    func() (*Handle, error) { return Open("false", LayerNetwork, PriorityHighest+1, FlagSniff) },
		"a priority under the lowest":    func() (*Handle, error) { return Open("false", LayerNetwork, PriorityLowest-1, FlagSniff) },
		// The flags are a UINT64 whose high word the DLL has to get too.
		"a flag in the high word":       func() (*Handle, error) { return Open("false", LayerNetwork, 0, FlagSniff|1<<40) },
		"a flag that is none":           func() (*Handle, error) { return Open("false", LayerNetwork, 0, FlagSniff|1<<31) },
		"sniffing and dropping at once": func() (*Handle, error) { return Open("false", LayerNetwork, 0, FlagSniff|FlagDrop) },
		"receiving and sending only":    func() (*Handle, error) { return Open("false", LayerNetwork, 0, FlagRecvOnly|FlagSendOnly) },
	} {
		h, err := open()
		if err != windows.ERROR_INVALID_PARAMETER || h != nil {
			t.Errorf("Open with %s = %v, %v; want nil, ERROR_INVALID_PARAMETER", name, h, err)
		}
		h.Close()
	}
}

func TestOpenHandsItsArgumentsToTheDLLAndReturnsItsHandle(t *testing.T) {
	shutdowns, closes := ttStubClose(t)
	var (
		gotFilter         string
		gotLayer, gotPrio uintptr
		gotFlags          uint64
		wantFlags                 = uint64(0x1122334455667788)
		handle            uintptr = 0x1234
	)
	ttStub(t, procWinDivertOpen, ttOpenStub(func(filter *byte, layer, priority uintptr, flags uint64) uintptr {
		gotFilter, gotLayer, gotPrio, gotFlags = windows.BytePtrToString(filter), layer, priority, flags
		return handle
	}))
	h, err := Open("tcp.DstPort == 80", LayerSocket, -5, wantFlags)
	if err != nil {
		t.Fatal(err)
	}
	if gotFilter != "tcp.DstPort == 80" || Layer(gotLayer) != LayerSocket || int16(gotPrio) != -5 || gotFlags != wantFlags {
		t.Errorf("the DLL got the filter %q, layer %d, priority %d and flags %#x", gotFilter, gotLayer, int16(gotPrio), gotFlags)
	}
	if h.Handle() != windows.Handle(handle) {
		t.Errorf("Handle = %#x, want the %#x of the DLL", h.Handle(), handle)
	}
	if err := h.Close(); err != nil || shutdowns.Load() != 1 || closes.Load() != 1 {
		t.Errorf("Close = %v after %d shutdowns and %d closes, want nil after one of each", err, shutdowns.Load(), closes.Load())
	}
	if _, err := Open("a\x00b", LayerNetwork, 0, 0); !errors.Is(err, syscall.EINVAL) {
		t.Errorf("Open of a filter with a NUL in it = %v, want EINVAL", err)
	}
}

func TestRecvAndSendHandTheirArgumentsToTheDLL(t *testing.T) {
	type call struct {
		handle    uintptr
		packet    *byte
		packetLen uintptr
		addr      *Address
	}
	var got call
	stub := func(handle uintptr, packet *byte, packetLen uintptr, ioLen *uint32, addr *Address) uintptr {
		got = call{handle, packet, packetLen, addr}
		*ioLen = 3
		return 1
	}
	ttStub(t, procWinDivertRecv, stub)
	ttStub(t, procWinDivertSend, stub)
	h := ttHandle(7)
	packet, addr := make([]byte, 5), new(Address)
	for name, fn := range map[string]func([]byte, *Address) (int, error){"Recv": h.Recv, "Send": h.Send} {
		if n, err := fn(packet, addr); n != 3 || err != nil {
			t.Errorf("%s = %d, %v; want the 3 bytes of the DLL", name, n, err)
		}
		if want := (call{7, &packet[0], 5, addr}); got != want {
			t.Errorf("%s: the DLL got %+v, want %+v", name, got, want)
		}
		// No packet and no address are NULL, not the address of nothing.
		if _, err := fn(packet[:0], nil); err != nil || got != (call{handle: 7}) {
			t.Errorf("%s of no packet: %v, the DLL got %+v", name, err, got)
		}
	}
}

func TestRecvReturnsTheLengthOfAPacketCutShort(t *testing.T) {
	ttStubFail(t, procWinDivertRecv, 0, windows.ERROR_INSUFFICIENT_BUFFER)
	ttStubFail(t, procWinDivertSend, 0, windows.ERROR_INSUFFICIENT_BUFFER)
	h := ttHandle(7)
	if n, err := h.Recv(make([]byte, 5), nil); n != 5 || err != windows.ERROR_INSUFFICIENT_BUFFER {
		t.Errorf("Recv = %d, %v for a packet longer than the buffer; want the 5 bytes of the buffer, ERROR_INSUFFICIENT_BUFFER", n, err)
	}
	if n, err := h.Send(make([]byte, 5), nil); n != 0 || err != windows.ERROR_INSUFFICIENT_BUFFER {
		t.Errorf("Send = %d, %v; want 0, ERROR_INSUFFICIENT_BUFFER", n, err)
	}
	ttStubFail(t, procWinDivertRecv, 0, windows.ERROR_NO_DATA)
	if n, err := h.Recv(make([]byte, 5), nil); n != 0 || err != windows.ERROR_NO_DATA {
		t.Errorf("Recv = %d, %v once shut down; want 0, ERROR_NO_DATA", n, err)
	}
}

func TestRecvExHandsItsArgumentsToTheDLL(t *testing.T) {
	type call struct {
		handle     uintptr
		packet     *byte
		packetLen  uintptr
		recvLen    *uint32
		flags      uint64
		addr       *Address
		addrLenPtr *uint32
		addrLen    uint32
		overlapped *windows.Overlapped
	}
	var got call
	ttStub(t, procWinDivertRecvEx, ttRecvExStub(func(handle uintptr, packet *byte, packetLen uintptr, recvLen *uint32, flags uint64, addr *Address, addrLen *uint32, overlapped *windows.Overlapped) uintptr {
		got = call{handle, packet, packetLen, recvLen, flags, addr, addrLen, 0, overlapped}
		if addrLen != nil {
			got.addrLen = *addrLen
			*addrLen = 80
		}
		if recvLen != nil {
			*recvLen = 3
		}
		return 1
	}))
	h := ttHandle(7)
	packet, addrs, overlapped := make([]byte, 5), make([]Address, 2), new(windows.Overlapped)
	recvLen, addrLen := uint32(99), uint32(99)
	const flags = 0x1122334455667788
	if err := h.RecvEx(packet, &recvLen, flags, addrs, &addrLen, overlapped); err != nil {
		t.Fatal(err)
	}
	if want := (call{7, &packet[0], 5, &recvLen, flags, &addrs[0], &addrLen, 2 * 80, overlapped}); got != want {
		t.Errorf("the DLL got %+v, want %+v", got, want)
	}
	if recvLen != 3 || addrLen != 80 {
		t.Errorf("RecvEx left the lengths %d and %d, want the 3 and 80 of the DLL", recvLen, addrLen)
	}
	// The DLL takes a batch at most.
	if err := h.RecvEx(packet, nil, 0, make([]Address, BatchMax+45), &addrLen, nil); err != nil || got.addrLen != BatchMax*80 || got.recvLen != nil || got.overlapped != nil {
		t.Errorf("RecvEx with %d addresses: %v, the DLL got %+v; want room for %d", BatchMax+45, err, got, BatchMax)
	}
	// Nothing is NULL, and no length to return is no length to set.
	if err := h.RecvEx(nil, nil, 0, nil, &addrLen, nil); err != nil || got != (call{handle: 7, addrLenPtr: &addrLen}) || addrLen != 80 {
		t.Errorf("RecvEx of nothing: %v, the DLL got %+v", err, got)
	}
	if err := h.RecvEx(packet, nil, 0, addrs, nil, nil); err != nil || got != (call{handle: 7, packet: &packet[0], packetLen: 5, addr: &addrs[0]}) {
		t.Errorf("RecvEx without a length of the addresses: %v, the DLL got %+v", err, got)
	}
}

func TestSendExHandsItsArgumentsToTheDLL(t *testing.T) {
	type call struct {
		handle     uintptr
		packet     *byte
		packetLen  uintptr
		sendLen    *uint32
		flags      uint64
		addr       *Address
		addrLen    uintptr
		overlapped *windows.Overlapped
	}
	var got call
	ttStub(t, procWinDivertSendEx, ttSendExStub(func(handle uintptr, packet *byte, packetLen uintptr, sendLen *uint32, flags uint64, addr *Address, addrLen uintptr, overlapped *windows.Overlapped) uintptr {
		got = call{handle, packet, packetLen, sendLen, flags, addr, addrLen, overlapped}
		if sendLen != nil {
			*sendLen = 3
		}
		return 1
	}))
	h := ttHandle(7)
	packet, addrs, overlapped := make([]byte, 5), make([]Address, 2), new(windows.Overlapped)
	sendLen := uint32(99)
	const flags = 0x1122334455667788
	if err := h.SendEx(packet, &sendLen, flags, addrs, overlapped); err != nil {
		t.Fatal(err)
	}
	if want := (call{7, &packet[0], 5, &sendLen, flags, &addrs[0], 2 * 80, overlapped}); got != want || sendLen != 3 {
		t.Errorf("the DLL got %+v and returned %d bytes, want %+v and 3", got, sendLen, want)
	}
	if err := h.SendEx(packet, nil, 0, make([]Address, BatchMax+45), nil); err != nil || got.addrLen != BatchMax*80 {
		t.Errorf("SendEx with %d addresses: %v, the DLL got %+v; want those of %d", BatchMax+45, err, got, BatchMax)
	}
	if err := h.SendEx(nil, nil, 0, nil, nil); err != nil || got != (call{handle: 7}) {
		t.Errorf("SendEx of nothing: %v, the DLL got %+v", err, got)
	}
}

func TestShutdownAndParamsHandTheirArgumentsToTheDLL(t *testing.T) {
	var gotHandle, gotHow, gotParam uintptr
	var gotValue uint64
	const value = 0x1122334455667788
	ttStub(t, procWinDivertShutdown, func(handle, how uintptr) uintptr {
		gotHandle, gotHow = handle, how
		return 1
	})
	ttStub(t, procWinDivertSetParam, ttSetParamStub(func(handle, param uintptr, v uint64) uintptr {
		gotHandle, gotParam, gotValue = handle, param, v
		return 1
	}))
	ttStub(t, procWinDivertGetParam, func(handle, param uintptr, v *uint64) uintptr {
		gotHandle, gotParam = handle, param
		*v = value
		return 1
	})
	h := ttHandle(7)
	if err := h.Shutdown(ShutdownSend); err != nil || gotHandle != 7 || Shutdown(gotHow) != ShutdownSend {
		t.Errorf("Shutdown = %v, the DLL got the handle %#x and %d", err, gotHandle, gotHow)
	}
	gotHandle = 0
	if err := h.SetParam(ParamQueueTime, value); err != nil || gotHandle != 7 || Param(gotParam) != ParamQueueTime || gotValue != value {
		t.Errorf("SetParam = %v, the DLL got the handle %#x, the parameter %d and the value %#x", err, gotHandle, gotParam, gotValue)
	}
	gotHandle = 0
	if v, err := h.GetParam(ParamVersionMinor); err != nil || v != value || gotHandle != 7 || Param(gotParam) != ParamVersionMinor {
		t.Errorf("GetParam = %#x, %v; the DLL got the handle %#x and the parameter %d", v, err, gotHandle, gotParam)
	}
}

func TestHelpersHandTheirArgumentsToTheDLL(t *testing.T) {
	type call struct {
		packet    *byte
		packetLen uintptr
		addr      *Address
		flags     uint64
	}
	var got call
	const flags = 0x1122334455667788
	ttStub(t, procWinDivertHelperCalcChecksums, ttCalcChecksumsStub(func(packet *byte, packetLen uintptr, addr *Address, flags uint64) uintptr {
		got = call{packet, packetLen, addr, flags}
		return 1
	}))
	packet, addr := make([]byte, 5), new(Address)
	if err := HelperCalcChecksums(packet, addr, flags); err != nil || got != (call{&packet[0], 5, addr, flags}) {
		t.Errorf("HelperCalcChecksums = %v, the DLL got %+v", err, got)
	}
	if err := HelperCalcChecksums(nil, nil, 0); err != nil || got != (call{}) {
		t.Errorf("HelperCalcChecksums of nothing = %v, the DLL got %+v", err, got)
	}
	for _, s := range []string{"a\x00b", "\x00"} {
		_, compileErr := HelperCompileFilter(s, LayerNetwork)
		_, evalErr := HelperEvalFilter(s, packet, addr)
		_, formatErr := HelperFormatFilter(s, LayerNetwork)
		for name, err := range map[string]error{
			"HelperCompileFilter": compileErr, "HelperEvalFilter": evalErr, "HelperFormatFilter": formatErr,
		} {
			if !errors.Is(err, syscall.EINVAL) {
				t.Errorf("%s(%q) = %v, want EINVAL for a string the DLL would read the start of", name, s, err)
			}
		}
	}
}

func TestCloseShutsDownAndClosesOnce(t *testing.T) {
	var order []string
	var mu sync.Mutex
	note := func(what string, handle, arg uintptr) {
		mu.Lock()
		defer mu.Unlock()
		order = append(order, what)
		if handle != 7 || arg != uintptr(ShutdownBoth) {
			t.Errorf("%s got the handle %#x and %d", what, handle, arg)
		}
	}
	ttStub(t, procWinDivertShutdown, func(handle, how uintptr) uintptr {
		note("shutdown", handle, how)
		// A handle that is shut down already, or cannot be, is closed all the same.
		return 0
	})
	ttStub(t, procWinDivertClose, func(handle uintptr) uintptr {
		note("close", handle, uintptr(ShutdownBoth))
		return 1
	})
	h := ttHandle(7)
	var wg sync.WaitGroup
	for range 16 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := h.Close(); err != nil {
				t.Errorf("Close = %v, want nil", err)
			}
		}()
	}
	wg.Wait()
	if len(order) != 2 || order[0] != "shutdown" || order[1] != "close" {
		t.Errorf("16 concurrent Closes made the DLL %v, want it to shut down, then close, once", order)
	}
	ttClosedHandle(t, "closed", h)
	if len(order) != 2 {
		t.Errorf("a closed handle reached the DLL: %v", order)
	}
}

func TestCloseReturnsTheErrorOfTheDLLOnce(t *testing.T) {
	ttStub(t, procWinDivertShutdown, func(uintptr) uintptr { return 1 })
	ttStubFail(t, procWinDivertClose, 0, windows.ERROR_ACCESS_DENIED)
	h := ttHandle(7)
	if err := h.Close(); err != windows.ERROR_ACCESS_DENIED {
		t.Errorf("Close = %v, want the ERROR_ACCESS_DENIED of the DLL", err)
	}
	ttClosedHandle(t, "closed", h)
}

func TestCloseEndsACallInProgressAndWaitsForIt(t *testing.T) {
	var inRecv atomic.Bool
	entered, release := make(chan struct{}), make(chan struct{})
	ttStub(t, procWinDivertRecv, func(uintptr) uintptr {
		inRecv.Store(true)
		close(entered)
		// As the driver does: the call returns once the handle is shut down. With what is not the point here.
		<-release
		inRecv.Store(false)
		return 1
	})
	ttStub(t, procWinDivertShutdown, func(uintptr) uintptr {
		close(release)
		return 1
	})
	var closedInRecv atomic.Bool
	ttStub(t, procWinDivertClose, func(uintptr) uintptr {
		closedInRecv.Store(inRecv.Load())
		return 1
	})
	h := ttHandle(7)
	recvErr := make(chan error)
	go func() {
		_, err := h.Recv(make([]byte, 1), nil)
		recvErr <- err
	}()
	<-entered
	if err := h.Close(); err != nil {
		t.Errorf("Close = %v, want nil", err)
	}
	if closedInRecv.Load() {
		t.Error("the handle was closed while Recv was using it")
	}
	select {
	case err := <-recvErr:
		if err != nil {
			t.Errorf("Recv = %v when the handle is closed, want what the DLL returned", err)
		}
	case <-time.After(10 * time.Second):
		t.Error("Recv did not return after Close")
	}
}

func TestHandleThatIsNoLongerUsedIsClosed(t *testing.T) {
	_, closes := ttStubClose(t)
	ttStub(t, procWinDivertOpen, func(uintptr) uintptr { return 7 })
	h, err := Open("true", LayerNetwork, 0, 0)
	if err != nil {
		t.Fatal(err)
	}
	if h.Handle() != 7 || closes.Load() != 0 {
		t.Fatalf("Open returned the handle %#x, closed %d times", h.Handle(), closes.Load())
	}
	h = nil
	for range 100 {
		runtime.GC()
		if closes.Load() != 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if n := closes.Load(); n != 1 {
		t.Errorf("a Handle that is no longer referenced was closed %d times, want once", n)
	}
}

func TestEscapeKeepsWhatItIsGivenOnTheHeap(t *testing.T) {
	// A variable that escapes is not on the stack, which this recursion makes grow, and move.
	var grow func(n int) byte
	grow = func(n int) byte {
		var pad [1024]byte
		if n == 0 {
			return pad[0]
		}
		return pad[n%len(pad)] + grow(n-1)
	}
	var x uint32
	p := escape(&x)
	before := uintptr(unsafe.Pointer(p))
	grow(200)
	if after := uintptr(unsafe.Pointer(p)); after != before {
		t.Errorf("an escaped variable moved from %#x to %#x", before, after)
	}
	if alwaysFalse || escapeSink != nil {
		t.Error("escape kept what it was given")
	}
}
