package windivert

import "unsafe"

// Layer is a WinDivert layer, WINDIVERT_LAYER.
type Layer uint32

const (
	LayerNetwork        Layer = 0 // WINDIVERT_LAYER_NETWORK: network packets to and from the local machine
	LayerNetworkForward Layer = 1 // WINDIVERT_LAYER_NETWORK_FORWARD: network packets passing through the local machine
	LayerFlow           Layer = 2 // WINDIVERT_LAYER_FLOW: network flow established and deleted events
	LayerSocket         Layer = 3 // WINDIVERT_LAYER_SOCKET: socket operation events
	LayerReflect        Layer = 4 // WINDIVERT_LAYER_REFLECT: WinDivert handle events
)

// Event is what a WinDivert handle captured, WINDIVERT_EVENT.
type Event uint32

const (
	EventNetworkPacket   Event = 0 // WINDIVERT_EVENT_NETWORK_PACKET: a network packet
	EventFlowEstablished Event = 1 // WINDIVERT_EVENT_FLOW_ESTABLISHED: a flow was established
	EventFlowDeleted     Event = 2 // WINDIVERT_EVENT_FLOW_DELETED: a flow was deleted
	EventSocketBind      Event = 3 // WINDIVERT_EVENT_SOCKET_BIND: a socket bind
	EventSocketConnect   Event = 4 // WINDIVERT_EVENT_SOCKET_CONNECT: a socket connect
	EventSocketListen    Event = 5 // WINDIVERT_EVENT_SOCKET_LISTEN: a socket listen
	EventSocketAccept    Event = 6 // WINDIVERT_EVENT_SOCKET_ACCEPT: a socket accept
	EventSocketClose     Event = 7 // WINDIVERT_EVENT_SOCKET_CLOSE: a socket close
	EventReflectOpen     Event = 8 // WINDIVERT_EVENT_REFLECT_OPEN: a WinDivert handle was opened
	EventReflectClose    Event = 9 // WINDIVERT_EVENT_REFLECT_CLOSE: a WinDivert handle was closed
)

// The flags of Open, WINDIVERT_FLAG_*.
const (
	FlagSniff     = 0x0001 // WINDIVERT_FLAG_SNIFF: copy packets instead of diverting them
	FlagDrop      = 0x0002 // WINDIVERT_FLAG_DROP: drop packets instead of diverting them
	FlagRecvOnly  = 0x0004 // WINDIVERT_FLAG_RECV_ONLY: the handle only receives
	FlagSendOnly  = 0x0008 // WINDIVERT_FLAG_SEND_ONLY: the handle only sends
	FlagNoInstall = 0x0010 // WINDIVERT_FLAG_NO_INSTALL: fail instead of installing the driver
	FlagFragments = 0x0020 // WINDIVERT_FLAG_FRAGMENTS: capture inbound IP fragments instead of reassembled packets
)

// Param is a parameter of a WinDivert handle, WINDIVERT_PARAM.
type Param uint32

const (
	ParamQueueLength  Param = 0 // WINDIVERT_PARAM_QUEUE_LENGTH: packet queue length
	ParamQueueTime    Param = 1 // WINDIVERT_PARAM_QUEUE_TIME: packet queue time, in milliseconds
	ParamQueueSize    Param = 2 // WINDIVERT_PARAM_QUEUE_SIZE: packet queue size, in bytes
	ParamVersionMajor Param = 3 // WINDIVERT_PARAM_VERSION_MAJOR: major version of the driver, read-only
	ParamVersionMinor Param = 4 // WINDIVERT_PARAM_VERSION_MINOR: minor version of the driver, read-only
)

// Shutdown is what Handle.Shutdown shuts down, WINDIVERT_SHUTDOWN.
type Shutdown uint32

const (
	ShutdownRecv Shutdown = 0x1 // WINDIVERT_SHUTDOWN_RECV: stop new packets being queued for Recv
	ShutdownSend Shutdown = 0x2 // WINDIVERT_SHUTDOWN_SEND: stop new packets being injected with Send
	ShutdownBoth Shutdown = 0x3 // WINDIVERT_SHUTDOWN_BOTH: both
)

// The limits of windivert.h.
const (
	PriorityHighest = 30000            // WINDIVERT_PRIORITY_HIGHEST
	PriorityLowest  = -PriorityHighest // WINDIVERT_PRIORITY_LOWEST

	ParamQueueLengthDefault = 4096     // WINDIVERT_PARAM_QUEUE_LENGTH_DEFAULT
	ParamQueueLengthMin     = 32       // WINDIVERT_PARAM_QUEUE_LENGTH_MIN
	ParamQueueLengthMax     = 16384    // WINDIVERT_PARAM_QUEUE_LENGTH_MAX
	ParamQueueTimeDefault   = 2000     // WINDIVERT_PARAM_QUEUE_TIME_DEFAULT: 2s
	ParamQueueTimeMin       = 100      // WINDIVERT_PARAM_QUEUE_TIME_MIN: 100ms
	ParamQueueTimeMax       = 16000    // WINDIVERT_PARAM_QUEUE_TIME_MAX: 16s
	ParamQueueSizeDefault   = 4194304  // WINDIVERT_PARAM_QUEUE_SIZE_DEFAULT: 4MB
	ParamQueueSizeMin       = 65535    // WINDIVERT_PARAM_QUEUE_SIZE_MIN: 64KB
	ParamQueueSizeMax       = 33554432 // WINDIVERT_PARAM_QUEUE_SIZE_MAX: 32MB

	BatchMax = 0xFF        // WINDIVERT_BATCH_MAX: the most packets RecvEx and SendEx take at once
	MTUMax   = 40 + 0xFFFF // WINDIVERT_MTU_MAX: the size of the largest packet
)

// The flags of HelperCalcChecksums, WINDIVERT_HELPER_NO_*_CHECKSUM.
const (
	HelperNoIPChecksum     = 1  // WINDIVERT_HELPER_NO_IP_CHECKSUM
	HelperNoICMPChecksum   = 2  // WINDIVERT_HELPER_NO_ICMP_CHECKSUM
	HelperNoICMPv6Checksum = 4  // WINDIVERT_HELPER_NO_ICMPV6_CHECKSUM
	HelperNoTCPChecksum    = 8  // WINDIVERT_HELPER_NO_TCP_CHECKSUM
	HelperNoUDPChecksum    = 16 // WINDIVERT_HELPER_NO_UDP_CHECKSUM
)

// DataNetwork is the data of an Address of the network and network forward layers, WINDIVERT_DATA_NETWORK.
type DataNetwork struct {
	IfIdx    uint32 // Packet's interface index
	SubIfIdx uint32 // Packet's sub-interface index
}

// DataFlow is the data of an Address of the flow layer, WINDIVERT_DATA_FLOW.
//
// An address is the 128 bits of an IPv6 address in four words, the least significant first, and an IPv4 address the
// IPv4-mapped one: 127.0.0.1 is {0x7f000001, 0x0000ffff, 0, 0}. Word i is so the bytes 12-4i to 15-4i, in big endian,
// of the 16 that netip.AddrFrom16 takes. The ports are in host byte order.
type DataFlow struct {
	EndpointID       uint64    // Endpoint ID
	ParentEndpointID uint64    // Parent endpoint ID
	ProcessID        uint32    // Process ID
	LocalAddr        [4]uint32 // Local address
	RemoteAddr       [4]uint32 // Remote address
	LocalPort        uint16    // Local port
	RemotePort       uint16    // Remote port
	Protocol         uint8     // Protocol
}

// DataSocket is the data of an Address of the socket layer, WINDIVERT_DATA_SOCKET. Its addresses and ports are as
// those of a DataFlow.
type DataSocket struct {
	EndpointID       uint64    // Endpoint ID
	ParentEndpointID uint64    // Parent endpoint ID
	ProcessID        uint32    // Process ID
	LocalAddr        [4]uint32 // Local address
	RemoteAddr       [4]uint32 // Remote address
	LocalPort        uint16    // Local port
	RemotePort       uint16    // Remote port
	Protocol         uint8     // Protocol
}

// DataReflect is the data of an Address of the reflect layer, WINDIVERT_DATA_REFLECT.
type DataReflect struct {
	Timestamp int64  // Handle open time
	ProcessID uint32 // Handle process ID
	Layer     Layer  // Handle layer
	Flags     uint64 // Handle flags
	Priority  int16  // Handle priority
}

// Address is the address of a captured or injected packet or event, WINDIVERT_ADDRESS. Its bit fields are read and
// set by its methods, and the data of its layer through Network, Flow, Socket and Reflect, which all view the same
// 64 bytes, as the members of the C union do.
type Address struct {
	Timestamp int64 // Packet's timestamp
	// bits holds Layer:8, Event:8, Sniffed:1, Outbound:1, Loopback:1, Impostor:1, IPv6:1, IPChecksum:1, TCPChecksum:1,
	// UDPChecksum:1 and Reserved1:8, from the lowest bit up.
	bits      uint32
	reserved2 uint32
	data      [64]byte
}

// Fail the build unless Address has the 80 bytes of WINDIVERT_ADDRESS and each layer's data fits its union.
var (
	_ [unsafe.Sizeof(Address{}) - 80]byte
	_ [80 - unsafe.Sizeof(Address{})]byte
	_ [64 - unsafe.Sizeof(DataNetwork{})]byte
	_ [64 - unsafe.Sizeof(DataFlow{})]byte
	_ [64 - unsafe.Sizeof(DataSocket{})]byte
	_ [64 - unsafe.Sizeof(DataReflect{})]byte
)

// The bit fields of Address.bits.
const (
	addressLayerMask   = 0xff
	addressEventShift  = 8
	addressEventMask   = 0xff << addressEventShift
	addressSniffed     = 1 << 16
	addressOutbound    = 1 << 17
	addressLoopback    = 1 << 18
	addressImpostor    = 1 << 19
	addressIPv6        = 1 << 20
	addressIPChecksum  = 1 << 21
	addressTCPChecksum = 1 << 22
	addressUDPChecksum = 1 << 23
)

func (a *Address) flag(mask uint32) bool {
	return a.bits&mask != 0
}

func (a *Address) setFlag(mask uint32, v bool) {
	if v {
		a.bits |= mask
	} else {
		a.bits &^= mask
	}
}

// Layer returns the packet's layer.
func (a *Address) Layer() Layer { return Layer(a.bits & addressLayerMask) }

// SetLayer sets the packet's layer, of which the address holds the low 8 bits.
func (a *Address) SetLayer(layer Layer) {
	a.bits = a.bits&^addressLayerMask | uint32(layer)&addressLayerMask
}

// Event returns the packet's event.
func (a *Address) Event() Event { return Event(a.bits & addressEventMask >> addressEventShift) }

// SetEvent sets the packet's event, of which the address holds the low 8 bits.
func (a *Address) SetEvent(event Event) {
	a.bits = a.bits&^addressEventMask | uint32(event)<<addressEventShift&addressEventMask
}

// Sniffed reports whether the packet was sniffed, not diverted.
func (a *Address) Sniffed() bool { return a.flag(addressSniffed) }

// SetSniffed sets whether the packet was sniffed.
func (a *Address) SetSniffed(v bool) { a.setFlag(addressSniffed, v) }

// Outbound reports whether the packet is outbound, not inbound.
func (a *Address) Outbound() bool { return a.flag(addressOutbound) }

// SetOutbound sets whether the packet is outbound.
func (a *Address) SetOutbound(v bool) { a.setFlag(addressOutbound, v) }

// Loopback reports whether the packet is a loopback packet.
func (a *Address) Loopback() bool { return a.flag(addressLoopback) }

// SetLoopback sets whether the packet is a loopback packet.
func (a *Address) SetLoopback(v bool) { a.setFlag(addressLoopback, v) }

// Impostor reports whether the packet is an impostor: one another driver injected, not the original.
func (a *Address) Impostor() bool { return a.flag(addressImpostor) }

// SetImpostor sets whether the packet is an impostor.
func (a *Address) SetImpostor(v bool) { a.setFlag(addressImpostor, v) }

// IPv6 reports whether the packet is IPv6, not IPv4.
func (a *Address) IPv6() bool { return a.flag(addressIPv6) }

// SetIPv6 sets whether the packet is IPv6.
func (a *Address) SetIPv6(v bool) { a.setFlag(addressIPv6, v) }

// IPChecksum reports whether the packet has a valid IPv4 checksum.
func (a *Address) IPChecksum() bool { return a.flag(addressIPChecksum) }

// SetIPChecksum sets whether the packet has a valid IPv4 checksum.
func (a *Address) SetIPChecksum(v bool) { a.setFlag(addressIPChecksum, v) }

// TCPChecksum reports whether the packet has a valid TCP checksum.
func (a *Address) TCPChecksum() bool { return a.flag(addressTCPChecksum) }

// SetTCPChecksum sets whether the packet has a valid TCP checksum.
func (a *Address) SetTCPChecksum(v bool) { a.setFlag(addressTCPChecksum, v) }

// UDPChecksum reports whether the packet has a valid UDP checksum.
func (a *Address) UDPChecksum() bool { return a.flag(addressUDPChecksum) }

// SetUDPChecksum sets whether the packet has a valid UDP checksum.
func (a *Address) SetUDPChecksum(v bool) { a.setFlag(addressUDPChecksum, v) }

// Network returns the address's data as that of the network and network forward layers.
func (a *Address) Network() *DataNetwork { return (*DataNetwork)(unsafe.Pointer(&a.data)) }

// Flow returns the address's data as that of the flow layer.
func (a *Address) Flow() *DataFlow { return (*DataFlow)(unsafe.Pointer(&a.data)) }

// Socket returns the address's data as that of the socket layer.
func (a *Address) Socket() *DataSocket { return (*DataSocket)(unsafe.Pointer(&a.data)) }

// Reflect returns the address's data as that of the reflect layer.
func (a *Address) Reflect() *DataReflect { return (*DataReflect)(unsafe.Pointer(&a.data)) }

// Version returns the version of the WinDivert binaries the package embeds, such as "2.2.2". It does not load them.
func Version() string { return version }
