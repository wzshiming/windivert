//go:build 386 || amd64

package windivert_test

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"os"
	"strings"
	"testing"
	"time"
	"unsafe"

	"golang.org/x/sys/windows"

	"github.com/wzshiming/windivert"
)

// ttE2E skips t unless the end-to-end tests are asked for: they install the WinDivert driver, which needs an elevated
// process and stays loaded until the next boot.
func ttE2E(t *testing.T) {
	t.Helper()
	if os.Getenv("WINDIVERT_E2E") != "1" {
		t.Skip("set WINDIVERT_E2E=1 in an elevated process to open WinDivert handles")
	}
}

// ttOpen opens a handle until the test ends. A Recv that nothing arrives for ends after half a minute rather than
// never.
func ttOpen(t *testing.T, filter string, layer windivert.Layer, flags uint64) *windivert.Handle {
	t.Helper()
	h, err := windivert.Open(filter, layer, 0, flags)
	if err != nil {
		t.Fatalf("Open(%q) = %v", filter, err)
	}
	watchdog := time.AfterFunc(30*time.Second, func() { h.Shutdown(windivert.ShutdownRecv) })
	t.Cleanup(func() {
		watchdog.Stop()
		if err := h.Close(); err != nil {
			t.Errorf("Close = %v", err)
		}
	})
	return h
}

// ttLoopback returns a UDP socket on a loopback port, one that sends to it, and a filter for what is sent.
func ttLoopback(t *testing.T) (listener, sender *net.UDPConn, filter string) {
	t.Helper()
	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { listener.Close() })
	addr := listener.LocalAddr().(*net.UDPAddr)
	if sender, err = net.DialUDP("udp4", nil, addr); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { sender.Close() })
	// WinDivert sees a loopback packet once, on its way out.
	return listener, sender, fmt.Sprintf("outbound and loopback and udp.DstPort == %d", addr.Port)
}

// ttSend sends payload from sender.
func ttSend(t *testing.T, sender *net.UDPConn, payload string) {
	t.Helper()
	if _, err := sender.Write([]byte(payload)); err != nil {
		t.Fatal(err)
	}
}

// ttArrives fails t unless the next datagram listener receives is payload.
func ttArrives(t *testing.T, listener *net.UDPConn, payload string) {
	t.Helper()
	listener.SetReadDeadline(time.Now().Add(10 * time.Second))
	buf := make([]byte, 2048)
	n, _, err := listener.ReadFromUDP(buf)
	if err != nil || string(buf[:n]) != payload {
		t.Errorf("the listener received %q, %v; want %q", buf[:n], err, payload)
	}
}

// ttNothingArrives fails t if listener receives a datagram.
func ttNothingArrives(t *testing.T, listener *net.UDPConn) {
	t.Helper()
	listener.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	buf := make([]byte, 2048)
	if n, _, err := listener.ReadFromUDP(buf); err == nil {
		t.Errorf("the listener received %q, want nothing while the handle holds the packet", buf[:n])
	}
}

// ttUDPPacket fails t unless packets starts with an IPv4 UDP packet to port, and returns its payload and what follows
// the packet.
func ttUDPPacket(t *testing.T, packets []byte, port int) (payload, rest []byte) {
	t.Helper()
	if len(packets) < 28 || packets[0] != 0x45 || packets[9] != 17 {
		t.Fatalf("% x does not start with an IPv4 UDP packet", packets)
	}
	length := int(binary.BigEndian.Uint16(packets[2:]))
	if length < 28 || length > len(packets) || int(binary.BigEndian.Uint16(packets[22:])) != port || int(binary.BigEndian.Uint16(packets[24:])) != length-20 {
		t.Fatalf("% x does not start with a UDP packet to port %d", packets, port)
	}
	return packets[28:length], packets[length:]
}

// ttPayload fails t unless packet is a UDP packet to the port of listener, and returns its payload.
func ttPayload(t *testing.T, packet []byte, listener *net.UDPConn) []byte {
	t.Helper()
	payload, rest := ttUDPPacket(t, packet, listener.LocalAddr().(*net.UDPAddr).Port)
	if len(rest) != 0 {
		t.Fatalf("%d bytes follow the packet in % x", len(rest), packet)
	}
	return payload
}

// ttAddr returns the address that the data of a flow or of a socket holds in words.
func ttAddr(words [4]uint32) netip.Addr {
	var b [16]byte
	for i, word := range words {
		binary.BigEndian.PutUint32(b[12-4*i:], word)
	}
	return netip.AddrFrom16(b).Unmap()
}

func TestE2ECaptureAndReinject(t *testing.T) {
	ttE2E(t)
	listener, sender, filter := ttLoopback(t)
	h := ttOpen(t, filter, windivert.LayerNetwork, 0)

	ttSend(t, sender, "ping")
	packet := make([]byte, windivert.MTUMax)
	var addr windivert.Address
	n, err := h.Recv(packet, &addr)
	if err != nil {
		t.Fatalf("Recv = %d, %v", n, err)
	}
	packet = packet[:n]
	if n != 20+8+4 || addr.Layer() != windivert.LayerNetwork || addr.Event() != windivert.EventNetworkPacket ||
		!addr.Outbound() || !addr.Loopback() || addr.IPv6() || addr.Impostor() || addr.Sniffed() || addr.Timestamp == 0 {
		t.Errorf("Recv returned %d bytes with the address %+v; want an outbound loopback IPv4 packet of 32", n, addr)
	}
	payload := ttPayload(t, packet, listener)
	if string(payload) != "ping" {
		t.Errorf("the packet carries %q, want %q", payload, "ping")
	}
	if ok, err := windivert.HelperEvalFilter(filter, packet, &addr); !ok || err != nil {
		t.Errorf("HelperEvalFilter of the filter the packet was captured with = %v, %v", ok, err)
	}
	// The handle took the packet: it goes no further unless it is sent on.
	ttNothingArrives(t, listener)

	copy(payload, "pong")
	if err := windivert.HelperCalcChecksums(packet, &addr, 0); err != nil {
		t.Fatalf("HelperCalcChecksums = %v", err)
	}
	if sent, err := h.Send(packet, &addr); sent != n || err != nil {
		t.Fatalf("Send = %d, %v; want %d", sent, err, n)
	}
	ttArrives(t, listener, "pong")
}

func TestE2ESniffLeavesThePacketOnItsWay(t *testing.T) {
	ttE2E(t)
	listener, sender, filter := ttLoopback(t)
	h := ttOpen(t, filter, windivert.LayerNetwork, windivert.FlagSniff|windivert.FlagRecvOnly)

	ttSend(t, sender, "ping")
	ttArrives(t, listener, "ping")
	packet := make([]byte, windivert.MTUMax)
	var addr windivert.Address
	n, err := h.Recv(packet, &addr)
	if err != nil || !addr.Sniffed() || !addr.Outbound() || !addr.Loopback() {
		t.Fatalf("Recv = %d, %v with the address %+v; want a sniffed packet", n, err, addr)
	}
	if payload := ttPayload(t, packet[:n], listener); string(payload) != "ping" {
		t.Errorf("the copy carries %q, want %q", payload, "ping")
	}
	if _, err := h.Send(packet[:n], &addr); err == nil {
		t.Error("Send = nil on a handle that only receives")
	}
}

func TestE2ERecvCutsShortAPacketLongerThanTheBuffer(t *testing.T) {
	ttE2E(t)
	listener, sender, filter := ttLoopback(t)
	h := ttOpen(t, filter, windivert.LayerNetwork, 0)

	ttSend(t, sender, strings.Repeat("x", 100))
	packet := bytes.Repeat([]byte{0xee}, 28)
	n, err := h.Recv(packet, nil)
	if n != len(packet) || err != windows.ERROR_INSUFFICIENT_BUFFER {
		t.Fatalf("Recv = %d, %v; want the %d bytes of the buffer and ERROR_INSUFFICIENT_BUFFER", n, err, len(packet))
	}
	// The start of the packet is there, to its last byte: the IPv4 header of a packet of 128 bytes, then the UDP one.
	port := listener.LocalAddr().(*net.UDPAddr).Port
	if packet[0] != 0x45 || int(packet[2])<<8|int(packet[3]) != 128 || int(packet[22])<<8|int(packet[23]) != port || int(packet[24])<<8|int(packet[25]) != 108 {
		t.Errorf("the buffer holds % x, want the headers of a UDP packet of 128 bytes to port %d", packet, port)
	}
	ttNothingArrives(t, listener)
}

func TestE2ERecvExAndSendExTakeABatch(t *testing.T) {
	ttE2E(t)
	listener, sender, filter := ttLoopback(t)
	h := ttOpen(t, filter, windivert.LayerNetwork, 0)

	// Packets of different lengths: where one starts in a batch is told by the length of those before it.
	want := []string{"a", "bcd", "ef", "ghij", "k"}
	for _, payload := range want {
		ttSend(t, sender, payload)
	}
	// They wait in the handle's queue, for at most the two seconds of ParamQueueTimeDefault.
	time.Sleep(200 * time.Millisecond)
	const addressSize = uint32(unsafe.Sizeof(windivert.Address{}))
	var got []string
	for len(got) < len(want) {
		buf, addrs := make([]byte, 4096), make([]windivert.Address, 8)
		recvLen, addrLen := uint32(0), uint32(0)
		if err := h.RecvEx(buf, &recvLen, 0, addrs, &addrLen, nil); err != nil {
			t.Fatalf("RecvEx = %v after %d packets", err, len(got))
		}
		count := int(addrLen / addressSize)
		if count == 0 || count > len(addrs) || addrLen%addressSize != 0 || recvLen == 0 {
			t.Fatalf("RecvEx returned %d bytes of packets and %d of addresses", recvLen, addrLen)
		}
		t.Logf("RecvEx returned %d packets in %d bytes", count, recvLen)
		rest := buf[:recvLen]
		for i := range count {
			var payload []byte
			payload, rest = ttUDPPacket(t, rest, listener.LocalAddr().(*net.UDPAddr).Port)
			if !addrs[i].Outbound() || !addrs[i].Loopback() || addrs[i].Layer() != windivert.LayerNetwork {
				t.Errorf("packet #%d of the batch has the address %+v", i+1, addrs[i])
			}
			got = append(got, string(payload))
		}
		if len(rest) != 0 {
			t.Errorf("%d bytes follow the %d packets of the batch", len(rest), count)
		}
		if len(got) == count && count != len(want) {
			t.Errorf("the first RecvEx returned %d packets, want the %d that were queued", count, len(want))
		}
		sendLen := uint32(0)
		if err := h.SendEx(buf[:recvLen], &sendLen, 0, addrs[:count], nil); err != nil || sendLen != recvLen {
			t.Fatalf("SendEx = %v after %d of %d bytes", err, sendLen, recvLen)
		}
	}
	if strings.Join(got, " ") != strings.Join(want, " ") {
		t.Errorf("the batches carry %q, want %q", got, want)
	}
	for _, payload := range want {
		ttArrives(t, listener, payload)
	}
}

// ttOverlapped returns an OVERLAPPED with an event of its own until the test ends.
func ttOverlapped(t *testing.T) *windows.Overlapped {
	t.Helper()
	event, err := windows.CreateEvent(nil, 1, 0, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { windows.CloseHandle(event) })
	return &windows.Overlapped{HEvent: event}
}

// ttResult waits for the overlapped operation on h to end and returns its result.
func ttResult(t *testing.T, h *windivert.Handle, overlapped *windows.Overlapped) (uint32, error) {
	t.Helper()
	if event, err := windows.WaitForSingleObject(overlapped.HEvent, 10_000); event != windows.WAIT_OBJECT_0 {
		t.Fatalf("the overlapped operation did not end: %#x, %v", event, err)
	}
	var n uint32
	err := windows.GetOverlappedResult(h.Handle(), overlapped, &n, false)
	return n, err
}

func TestE2EOverlappedRecvExAndSendEx(t *testing.T) {
	ttE2E(t)
	listener, sender, filter := ttLoopback(t)
	h := ttOpen(t, filter, windivert.LayerNetwork, 0)

	// Nothing to receive yet: the operation is left pending, and cancelled.
	buf, addrs, addrLen := make([]byte, 4096), make([]windivert.Address, 2), new(uint32)
	overlapped := ttOverlapped(t)
	if err := h.RecvEx(buf, nil, 0, addrs, addrLen, overlapped); err != windows.ERROR_IO_PENDING {
		t.Fatalf("RecvEx with nothing to receive = %v, want ERROR_IO_PENDING", err)
	}
	if err := windows.CancelIoEx(h.Handle(), overlapped); err != nil {
		t.Fatalf("CancelIoEx = %v", err)
	}
	if n, err := ttResult(t, h, overlapped); err != windows.ERROR_OPERATION_ABORTED {
		t.Errorf("the cancelled RecvEx ended with %d, %v; want ERROR_OPERATION_ABORTED", n, err)
	}

	// The driver writes the packet, the address and the length of the addresses when the packet comes.
	buf, addrs, addrLen = make([]byte, 4096), make([]windivert.Address, 2), new(uint32)
	overlapped = ttOverlapped(t)
	if err := h.RecvEx(buf, nil, 0, addrs, addrLen, overlapped); err != windows.ERROR_IO_PENDING {
		t.Fatalf("RecvEx with nothing to receive = %v, want ERROR_IO_PENDING", err)
	}
	ttSend(t, sender, "ping")
	n, err := ttResult(t, h, overlapped)
	if err != nil || n != 20+8+4 || *addrLen != uint32(unsafe.Sizeof(addrs[0])) || !addrs[0].Outbound() || !addrs[0].Loopback() {
		t.Fatalf("the RecvEx ended with %d, %v, %d bytes of addresses and the address %+v", n, err, *addrLen, addrs[0])
	}
	if payload := ttPayload(t, buf[:n], listener); string(payload) != "ping" {
		t.Errorf("the packet carries %q, want %q", payload, "ping")
	}
	ttNothingArrives(t, listener)

	overlapped = ttOverlapped(t)
	if err := h.SendEx(buf[:n], nil, 0, addrs[:1], overlapped); err != nil && err != windows.ERROR_IO_PENDING {
		t.Fatalf("SendEx = %v", err)
	}
	if sent, err := ttResult(t, h, overlapped); err != nil || sent != n {
		t.Errorf("the SendEx ended with %d, %v; want %d", sent, err, n)
	}
	ttArrives(t, listener, "ping")
}

func TestE2EParams(t *testing.T) {
	ttE2E(t)
	h := ttOpen(t, "false", windivert.LayerNetwork, windivert.FlagSniff)
	major, majorErr := h.GetParam(windivert.ParamVersionMajor)
	minor, minorErr := h.GetParam(windivert.ParamVersionMinor)
	if got := fmt.Sprintf("%d.%d.", major, minor); majorErr != nil || minorErr != nil || !strings.HasPrefix(windivert.Version()+".", got) {
		t.Errorf("the driver is version %s (%v, %v), want that of the DLL, %s", got, majorErr, minorErr, windivert.Version())
	}
	for param, want := range map[windivert.Param]uint64{
		windivert.ParamQueueLength: windivert.ParamQueueLengthDefault,
		windivert.ParamQueueTime:   windivert.ParamQueueTimeDefault,
		windivert.ParamQueueSize:   windivert.ParamQueueSizeDefault,
	} {
		if got, err := h.GetParam(param); got != want || err != nil {
			t.Errorf("GetParam(%d) = %d, %v; want the default %d", param, got, err, want)
		}
	}
	// A value that is not all in its low word arrives whole, or would be in range.
	for param, value := range map[windivert.Param]uint64{
		windivert.ParamQueueLength: windivert.ParamQueueLengthMax,
		windivert.ParamQueueTime:   windivert.ParamQueueTimeMin,
		windivert.ParamQueueSize:   windivert.ParamQueueSizeMax - 1,
	} {
		if err := h.SetParam(param, value); err != nil {
			t.Errorf("SetParam(%d, %d) = %v", param, value, err)
		}
		if got, err := h.GetParam(param); got != value || err != nil {
			t.Errorf("GetParam(%d) = %d, %v; want the %d that was set", param, got, err, value)
		}
		if err := h.SetParam(param, 1<<32|value); err != windows.ERROR_INVALID_PARAMETER {
			t.Errorf("SetParam(%d, 1<<32|%d) = %v, want ERROR_INVALID_PARAMETER", param, value, err)
		}
	}
	if err := h.SetParam(windivert.ParamQueueLength, windivert.ParamQueueLengthMax+1); err != windows.ERROR_INVALID_PARAMETER {
		t.Errorf("SetParam of a queue length over the maximum = %v, want ERROR_INVALID_PARAMETER", err)
	}
	if err := h.SetParam(windivert.ParamVersionMajor, 3); err != windows.ERROR_INVALID_PARAMETER {
		t.Errorf("SetParam of the version = %v, want ERROR_INVALID_PARAMETER", err)
	}
	if _, err := h.GetParam(windivert.ParamVersionMinor + 1); err != windows.ERROR_INVALID_PARAMETER {
		t.Errorf("GetParam of no parameter = %v, want ERROR_INVALID_PARAMETER", err)
	}
}

func TestE2EShutdownEndsRecv(t *testing.T) {
	ttE2E(t)
	listener, sender, filter := ttLoopback(t)
	h := ttOpen(t, filter, windivert.LayerNetwork, 0)

	// What is queued is still received once the handle is shut down for receiving.
	ttSend(t, sender, "ping")
	time.Sleep(200 * time.Millisecond)
	if err := h.Shutdown(windivert.ShutdownRecv); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	packet := make([]byte, windivert.MTUMax)
	var addr windivert.Address
	n, err := h.Recv(packet, &addr)
	if err != nil {
		t.Fatalf("Recv of the queued packet = %d, %v", n, err)
	}
	for i := range 2 {
		if n, err := h.Recv(packet[n:], nil); n != 0 || err != windows.ERROR_NO_DATA {
			t.Errorf("Recv #%d of an empty queue = %d, %v; want 0, ERROR_NO_DATA", i+1, n, err)
		}
	}
	// An overlapped operation ends the same, at once or as its result.
	overlapped := ttOverlapped(t)
	err = h.RecvEx(packet[n:], nil, 0, nil, nil, overlapped)
	if err == windows.ERROR_IO_PENDING {
		_, err = ttResult(t, h, overlapped)
	}
	if err != windows.ERROR_NO_DATA {
		t.Errorf("overlapped RecvEx of an empty queue = %v, want ERROR_NO_DATA", err)
	}
	// Sending is not shut down.
	if sent, err := h.Send(packet[:n], &addr); sent != n || err != nil {
		t.Errorf("Send = %d, %v; want %d", sent, err, n)
	}
	ttArrives(t, listener, "ping")
	if err := h.Shutdown(windivert.ShutdownSend); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	if sent, err := h.Send(packet[:n], &addr); err == nil {
		t.Errorf("Send = %d, nil once shut down for sending", sent)
	}
}

func TestE2EShutdownAndCloseEndABlockedRecv(t *testing.T) {
	ttE2E(t)
	type result struct {
		n   int
		err error
	}
	recv := func(h *windivert.Handle) <-chan result {
		done := make(chan result, 1)
		go func() {
			n, err := h.Recv(make([]byte, windivert.MTUMax), nil)
			done <- result{n, err}
		}()
		// Let it block.
		time.Sleep(200 * time.Millisecond)
		return done
	}
	wait := func(what string, done <-chan result) {
		t.Helper()
		select {
		case r := <-done:
			if r.n != 0 || r.err != windows.ERROR_NO_DATA {
				t.Errorf("Recv = %d, %v after %s; want 0, ERROR_NO_DATA", r.n, r.err, what)
			}
		case <-time.After(10 * time.Second):
			t.Fatalf("Recv is still blocked after %s", what)
		}
	}

	h := ttOpen(t, "false", windivert.LayerNetwork, windivert.FlagSniff)
	done := recv(h)
	if err := h.Shutdown(windivert.ShutdownRecv); err != nil {
		t.Fatalf("Shutdown = %v", err)
	}
	wait("Shutdown", done)

	h = ttOpen(t, "false", windivert.LayerNetwork, windivert.FlagSniff)
	first, second := recv(h), recv(h)
	if err := h.Close(); err != nil {
		t.Fatalf("Close = %v", err)
	}
	wait("Close", first)
	wait("Close", second)
	if handle := h.Handle(); handle != 0 {
		t.Errorf("Handle = %#x once closed, want 0", handle)
	}
	_, recvErr := h.Recv(make([]byte, 1), nil)
	_, sendErr := h.Send(make([]byte, 1), nil)
	_, getErr := h.GetParam(windivert.ParamQueueLength)
	for name, err := range map[string]error{
		"Recv": recvErr, "Send": sendErr, "GetParam": getErr, "Shutdown": h.Shutdown(windivert.ShutdownBoth),
		"SetParam": h.SetParam(windivert.ParamQueueLength, windivert.ParamQueueLengthMin),
		"RecvEx":   h.RecvEx(nil, nil, 0, nil, nil, nil), "SendEx": h.SendEx(nil, nil, 0, nil, nil),
	} {
		if !errors.Is(err, windows.ERROR_INVALID_HANDLE) {
			t.Errorf("%s = %v once closed, want ERROR_INVALID_HANDLE", name, err)
		}
	}
	if err := h.Close(); err != nil {
		t.Errorf("a second Close = %v, want nil", err)
	}
}

func TestE2ESocketLayerReportsEventsOfTheProcess(t *testing.T) {
	ttE2E(t)
	// A port that is free, to bind by its number once the handle is open.
	probe, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	port := probe.LocalAddr().(*net.UDPAddr).Port
	probe.Close()
	filter := fmt.Sprintf("processId == %d and event == BIND and localPort == %d", os.Getpid(), port)
	h := ttOpen(t, filter, windivert.LayerSocket, windivert.FlagSniff|windivert.FlagRecvOnly)

	listener, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: port})
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	// An event has no packet.
	var addr windivert.Address
	n, err := h.Recv(nil, &addr)
	if err != nil || n != 0 {
		t.Fatalf("Recv = %d, %v; want the event of binding port %d", n, err, port)
	}
	socket := addr.Socket()
	t.Logf("the address %+v, of the socket %+v", addr, *socket)
	if addr.Layer() != windivert.LayerSocket || addr.Event() != windivert.EventSocketBind || addr.Timestamp == 0 {
		t.Errorf("Recv returned an event %d of the layer %d, want a bind at the socket layer", addr.Event(), addr.Layer())
	}
	// The addresses are in host byte order, the low word first, with an IPv4 one mapped to IPv6: ::ffff:127.0.0.1.
	if int(socket.ProcessID) != os.Getpid() || int(socket.LocalPort) != port || socket.Protocol != 17 ||
		socket.LocalAddr != [4]uint32{0x7f000001, 0x0000ffff, 0, 0} || ttAddr(socket.LocalAddr) != netip.MustParseAddr("127.0.0.1") {
		t.Errorf("the event is of process %d, protocol %d and %#x port %d; want process %d, UDP and 127.0.0.1 port %d",
			socket.ProcessID, socket.Protocol, socket.LocalAddr, socket.LocalPort, os.Getpid(), port)
	}
	if ok, err := windivert.HelperEvalFilter(filter, nil, &addr); !ok || err != nil {
		t.Errorf("HelperEvalFilter of the filter the event was captured with = %v, %v", ok, err)
	}
}
