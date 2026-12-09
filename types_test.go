package windivert

import (
	"bytes"
	"encoding/binary"
	"testing"
	"unsafe"
)

// ttLittleEndian skips t on a big-endian machine: the types mirror the layout the C structs have on Windows.
func ttLittleEndian(t *testing.T) {
	t.Helper()
	if x := uint16(1); *(*byte)(unsafe.Pointer(&x)) != 1 {
		t.Skip("the layout under test is that of a little-endian machine")
	}
}

// ttBytes returns the memory of *v.
func ttBytes[T any](v *T) []byte {
	return unsafe.Slice((*byte)(unsafe.Pointer(v)), unsafe.Sizeof(*v))
}

func TestConstantsAreThoseOfWinDivertH(t *testing.T) {
	for name, c := range map[string]struct{ got, want int64 }{
		"LayerNetwork":            {int64(LayerNetwork), 0},
		"LayerNetworkForward":     {int64(LayerNetworkForward), 1},
		"LayerFlow":               {int64(LayerFlow), 2},
		"LayerSocket":             {int64(LayerSocket), 3},
		"LayerReflect":            {int64(LayerReflect), 4},
		"EventNetworkPacket":      {int64(EventNetworkPacket), 0},
		"EventFlowEstablished":    {int64(EventFlowEstablished), 1},
		"EventFlowDeleted":        {int64(EventFlowDeleted), 2},
		"EventSocketBind":         {int64(EventSocketBind), 3},
		"EventSocketConnect":      {int64(EventSocketConnect), 4},
		"EventSocketListen":       {int64(EventSocketListen), 5},
		"EventSocketAccept":       {int64(EventSocketAccept), 6},
		"EventSocketClose":        {int64(EventSocketClose), 7},
		"EventReflectOpen":        {int64(EventReflectOpen), 8},
		"EventReflectClose":       {int64(EventReflectClose), 9},
		"FlagSniff":               {FlagSniff, 0x0001},
		"FlagDrop":                {FlagDrop, 0x0002},
		"FlagRecvOnly":            {FlagRecvOnly, 0x0004},
		"FlagSendOnly":            {FlagSendOnly, 0x0008},
		"FlagNoInstall":           {FlagNoInstall, 0x0010},
		"FlagFragments":           {FlagFragments, 0x0020},
		"ParamQueueLength":        {int64(ParamQueueLength), 0},
		"ParamQueueTime":          {int64(ParamQueueTime), 1},
		"ParamQueueSize":          {int64(ParamQueueSize), 2},
		"ParamVersionMajor":       {int64(ParamVersionMajor), 3},
		"ParamVersionMinor":       {int64(ParamVersionMinor), 4},
		"ShutdownRecv":            {int64(ShutdownRecv), 1},
		"ShutdownSend":            {int64(ShutdownSend), 2},
		"ShutdownBoth":            {int64(ShutdownBoth), 3},
		"PriorityHighest":         {PriorityHighest, 30000},
		"PriorityLowest":          {PriorityLowest, -30000},
		"ParamQueueLengthDefault": {ParamQueueLengthDefault, 4096},
		"ParamQueueLengthMin":     {ParamQueueLengthMin, 32},
		"ParamQueueLengthMax":     {ParamQueueLengthMax, 16384},
		"ParamQueueTimeDefault":   {ParamQueueTimeDefault, 2000},
		"ParamQueueTimeMin":       {ParamQueueTimeMin, 100},
		"ParamQueueTimeMax":       {ParamQueueTimeMax, 16000},
		"ParamQueueSizeDefault":   {ParamQueueSizeDefault, 4194304},
		"ParamQueueSizeMin":       {ParamQueueSizeMin, 65535},
		"ParamQueueSizeMax":       {ParamQueueSizeMax, 33554432},
		"BatchMax":                {BatchMax, 255},
		"MTUMax":                  {MTUMax, 65575},
		"HelperNoIPChecksum":      {HelperNoIPChecksum, 1},
		"HelperNoICMPChecksum":    {HelperNoICMPChecksum, 2},
		"HelperNoICMPv6Checksum":  {HelperNoICMPv6Checksum, 4},
		"HelperNoTCPChecksum":     {HelperNoTCPChecksum, 8},
		"HelperNoUDPChecksum":     {HelperNoUDPChecksum, 16},
	} {
		if c.got != c.want {
			t.Errorf("%s = %d, want %d", name, c.got, c.want)
		}
	}
}

func TestAddressAndItsDataHaveTheOffsetsOfTheCStructs(t *testing.T) {
	var a Address
	var flow DataFlow
	var socket DataSocket
	var reflect DataReflect
	var network DataNetwork
	for name, c := range map[string]struct{ got, want uintptr }{
		"Address.Timestamp":           {unsafe.Offsetof(a.Timestamp), 0},
		"Address.bits":                {unsafe.Offsetof(a.bits), 8},
		"Address.reserved2":           {unsafe.Offsetof(a.reserved2), 12},
		"Address.data":                {unsafe.Offsetof(a.data), 16},
		"DataNetwork.IfIdx":           {unsafe.Offsetof(network.IfIdx), 0},
		"DataNetwork.SubIfIdx":        {unsafe.Offsetof(network.SubIfIdx), 4},
		"DataFlow.EndpointID":         {unsafe.Offsetof(flow.EndpointID), 0},
		"DataFlow.ParentEndpointID":   {unsafe.Offsetof(flow.ParentEndpointID), 8},
		"DataFlow.ProcessID":          {unsafe.Offsetof(flow.ProcessID), 16},
		"DataFlow.LocalAddr":          {unsafe.Offsetof(flow.LocalAddr), 20},
		"DataFlow.RemoteAddr":         {unsafe.Offsetof(flow.RemoteAddr), 36},
		"DataFlow.LocalPort":          {unsafe.Offsetof(flow.LocalPort), 52},
		"DataFlow.RemotePort":         {unsafe.Offsetof(flow.RemotePort), 54},
		"DataFlow.Protocol":           {unsafe.Offsetof(flow.Protocol), 56},
		"DataSocket.EndpointID":       {unsafe.Offsetof(socket.EndpointID), 0},
		"DataSocket.ParentEndpointID": {unsafe.Offsetof(socket.ParentEndpointID), 8},
		"DataSocket.ProcessID":        {unsafe.Offsetof(socket.ProcessID), 16},
		"DataSocket.LocalAddr":        {unsafe.Offsetof(socket.LocalAddr), 20},
		"DataSocket.RemoteAddr":       {unsafe.Offsetof(socket.RemoteAddr), 36},
		"DataSocket.LocalPort":        {unsafe.Offsetof(socket.LocalPort), 52},
		"DataSocket.RemotePort":       {unsafe.Offsetof(socket.RemotePort), 54},
		"DataSocket.Protocol":         {unsafe.Offsetof(socket.Protocol), 56},
		"DataReflect.Timestamp":       {unsafe.Offsetof(reflect.Timestamp), 0},
		"DataReflect.ProcessID":       {unsafe.Offsetof(reflect.ProcessID), 8},
		"DataReflect.Layer":           {unsafe.Offsetof(reflect.Layer), 12},
		"DataReflect.Flags":           {unsafe.Offsetof(reflect.Flags), 16},
		"DataReflect.Priority":        {unsafe.Offsetof(reflect.Priority), 24},
	} {
		if c.got != c.want {
			t.Errorf("%s is at offset %d, want %d", name, c.got, c.want)
		}
	}
}

func TestAddressReadsTheBitFieldsOfTheCStruct(t *testing.T) {
	ttLittleEndian(t)
	// The UINT32 after the timestamp holds Layer and Event in its first two bytes and the flags in its third.
	flags := []struct {
		bit byte
		get func(*Address) bool
		set func(*Address, bool)
	}{
		{0x01, (*Address).Sniffed, (*Address).SetSniffed},
		{0x02, (*Address).Outbound, (*Address).SetOutbound},
		{0x04, (*Address).Loopback, (*Address).SetLoopback},
		{0x08, (*Address).Impostor, (*Address).SetImpostor},
		{0x10, (*Address).IPv6, (*Address).SetIPv6},
		{0x20, (*Address).IPChecksum, (*Address).SetIPChecksum},
		{0x40, (*Address).TCPChecksum, (*Address).SetTCPChecksum},
		{0x80, (*Address).UDPChecksum, (*Address).SetUDPChecksum},
	}
	for i, f := range flags {
		var a Address
		raw := ttBytes(&a)
		raw[10] = f.bit
		for j, g := range flags {
			if got := g.get(&a); got != (i == j) {
				t.Errorf("with byte 10 = %#02x, flag #%d reads %v", f.bit, j, got)
			}
		}
		// Clearing the flag among all others set clears its bit alone.
		for k := range raw {
			raw[k] = 0xff
		}
		f.set(&a, false)
		want := bytes.Repeat([]byte{0xff}, len(raw))
		want[10] &^= f.bit
		if !bytes.Equal(raw, want) {
			t.Errorf("clearing flag #%d left % x, want % x", i, raw, want)
		}
		for k := range raw {
			raw[k] = 0
		}
		f.set(&a, true)
		want = make([]byte, len(raw))
		want[10] = f.bit
		if !bytes.Equal(raw, want) {
			t.Errorf("setting flag #%d left % x, want % x", i, raw, want)
		}
	}
}

func TestAddressLayerAndEventAreItsNinthAndTenthBytes(t *testing.T) {
	ttLittleEndian(t)
	var a Address
	raw := ttBytes(&a)
	raw[8], raw[9] = byte(LayerReflect), byte(EventReflectClose)
	if a.Layer() != LayerReflect || a.Event() != EventReflectClose {
		t.Errorf("Layer, Event = %d, %d; want %d, %d", a.Layer(), a.Event(), LayerReflect, EventReflectClose)
	}
	for k := range raw {
		raw[k] = 0xff
	}
	a.SetLayer(LayerSocket)
	a.SetEvent(EventSocketAccept)
	want := bytes.Repeat([]byte{0xff}, len(raw))
	want[8], want[9] = byte(LayerSocket), byte(EventSocketAccept)
	if !bytes.Equal(raw, want) {
		t.Errorf("SetLayer and SetEvent left % x, want % x", raw, want)
	}
	// Only the low 8 bits of a layer or event fit.
	a.SetLayer(0x1ff)
	a.SetEvent(0x200)
	if a.Layer() != 0xff || a.Event() != 0 || raw[10] != 0xff {
		t.Errorf("Layer, Event = %#x, %#x with flags %#02x after setting 0x1ff and 0x200; want 0xff, 0 and the flags kept", a.Layer(), a.Event(), raw[10])
	}
}

func TestAddressDataViewsShareTheUnionAfterTheHeader(t *testing.T) {
	ttLittleEndian(t)
	var a Address
	raw := ttBytes(&a)
	a.Timestamp = 0x0102030405060708
	if got := binary.LittleEndian.Uint64(raw); got != 0x0102030405060708 {
		t.Errorf("Timestamp is stored as %#x at offset 0", got)
	}
	for i := range raw[16:] {
		raw[16+i] = byte(i)
	}
	if n := a.Network(); n.IfIdx != 0x03020100 || n.SubIfIdx != 0x07060504 {
		t.Errorf("Network = %+v, want the first 8 bytes of the union", *n)
	}
	f := a.Flow()
	if f.EndpointID != 0x0706050403020100 || f.ParentEndpointID != 0x0f0e0d0c0b0a0908 || f.ProcessID != 0x13121110 ||
		f.LocalAddr != [4]uint32{0x17161514, 0x1b1a1918, 0x1f1e1d1c, 0x23222120} ||
		f.RemoteAddr != [4]uint32{0x27262524, 0x2b2a2928, 0x2f2e2d2c, 0x33323130} ||
		f.LocalPort != 0x3534 || f.RemotePort != 0x3736 || f.Protocol != 0x38 {
		t.Errorf("Flow = %+v, want the fields of WINDIVERT_DATA_FLOW", *f)
	}
	if s := a.Socket(); *(*DataFlow)(unsafe.Pointer(s)) != *f {
		t.Errorf("Socket = %+v, want the fields Flow has: %+v", *s, *f)
	}
	r := a.Reflect()
	if r.Timestamp != 0x0706050403020100 || r.ProcessID != 0x0b0a0908 || r.Layer != 0x0f0e0d0c ||
		r.Flags != 0x1716151413121110 || r.Priority != 0x1918 {
		t.Errorf("Reflect = %+v, want the fields of WINDIVERT_DATA_REFLECT", *r)
	}
	a.Network().IfIdx = 0xdeadbeef
	if got := binary.LittleEndian.Uint32(raw[16:]); got != 0xdeadbeef {
		t.Errorf("writing Network().IfIdx stored %#x in the union", got)
	}
}
