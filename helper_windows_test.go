//go:build 386 || amd64

package windivert

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
	"strings"
	"syscall"
	"testing"

	"golang.org/x/sys/windows"
)

// The protocol numbers of the packets the tests make.
const (
	ttProtoICMP   = 1
	ttProtoTCP    = 6
	ttProtoUDP    = 17
	ttProtoICMPv6 = 58
)

// ttIPv4 returns an IPv4 packet from 10.0.0.1 to 10.0.0.2 that carries body as protocol, with no checksum.
func ttIPv4(protocol uint8, body []byte) []byte {
	p := make([]byte, 20+len(body))
	p[0] = 0x45
	binary.BigEndian.PutUint16(p[2:], uint16(len(p)))
	p[8] = 64
	p[9] = protocol
	copy(p[12:], []byte{10, 0, 0, 1})
	copy(p[16:], []byte{10, 0, 0, 2})
	copy(p[20:], body)
	return p
}

// ttIPv6 returns an IPv6 packet from 2001:db8::1 to 2001:db8::2 that carries body as protocol.
func ttIPv6(protocol uint8, body []byte) []byte {
	p := make([]byte, 40+len(body))
	p[0] = 0x60
	binary.BigEndian.PutUint16(p[4:], uint16(len(body)))
	p[6] = protocol
	p[7] = 64
	copy(p[8:], []byte{0x20, 0x01, 0x0d, 0xb8, 15: 1})
	copy(p[24:], []byte{0x20, 0x01, 0x0d, 0xb8, 15: 2})
	copy(p[40:], body)
	return p
}

// ttUDP returns a UDP datagram from port 1234 to port 53 with payload, with no checksum.
func ttUDP(payload string) []byte {
	b := make([]byte, 8+len(payload))
	binary.BigEndian.PutUint16(b[0:], 1234)
	binary.BigEndian.PutUint16(b[2:], 53)
	binary.BigEndian.PutUint16(b[4:], uint16(len(b)))
	copy(b[8:], payload)
	return b
}

// ttTCP returns a TCP SYN segment from port 1234 to port 80 with payload, with no checksum.
func ttTCP(payload string) []byte {
	b := make([]byte, 20+len(payload))
	binary.BigEndian.PutUint16(b[0:], 1234)
	binary.BigEndian.PutUint16(b[2:], 80)
	binary.BigEndian.PutUint32(b[4:], 0x01020304)
	b[12] = 5 << 4
	b[13] = 0x02
	binary.BigEndian.PutUint16(b[14:], 8192)
	copy(b[20:], payload)
	return b
}

// ttICMP returns an ICMP or ICMPv6 message of the type typ with payload, with no checksum.
func ttICMP(typ uint8, payload string) []byte {
	b := make([]byte, 8+len(payload))
	b[0] = typ
	binary.BigEndian.PutUint32(b[4:], 0x00010002)
	copy(b[8:], payload)
	return b
}

// ttSum returns the Internet checksum of parts, each but the last of an even length: 0 for data that holds its own.
func ttSum(parts ...[]byte) uint16 {
	var sum uint32
	for _, part := range parts {
		for i := 0; i+1 < len(part); i += 2 {
			sum += uint32(binary.BigEndian.Uint16(part[i:]))
		}
		if len(part)%2 == 1 {
			sum += uint32(part[len(part)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = sum&0xffff + sum>>16
	}
	return ^uint16(sum)
}

// ttTransportSum returns the Internet checksum of what the IPv4 or IPv6 packet carries, with its pseudo header if
// pseudo: 0 if the checksum in it is right.
func ttTransportSum(packet []byte, pseudo bool) uint16 {
	if packet[0]>>4 == 4 {
		body := packet[20:]
		if !pseudo {
			return ttSum(body)
		}
		return ttSum(packet[12:20], []byte{0, packet[9]}, binary.BigEndian.AppendUint16(nil, uint16(len(body))), body)
	}
	body := packet[40:]
	return ttSum(packet[8:40], binary.BigEndian.AppendUint32(nil, uint32(len(body))), []byte{0, 0, 0, packet[6]}, body)
}

func TestHelperCalcChecksumsSetsTheChecksums(t *testing.T) {
	for name, tt := range map[string]struct {
		packet       []byte
		ip, tcp, udp bool
		pseudo       bool
		transportAt  int
	}{
		"IPv4 UDP":    {ttIPv4(ttProtoUDP, ttUDP("abc")), true, false, true, true, 20 + 6},
		"IPv4 TCP":    {ttIPv4(ttProtoTCP, ttTCP("abc")), true, true, false, true, 20 + 16},
		"IPv4 ICMP":   {ttIPv4(ttProtoICMP, ttICMP(8, "abc")), true, false, false, false, 20 + 2},
		"IPv6 UDP":    {ttIPv6(ttProtoUDP, ttUDP("abc")), false, false, true, true, 40 + 6},
		"IPv6 TCP":    {ttIPv6(ttProtoTCP, ttTCP("abc")), false, true, false, true, 40 + 16},
		"IPv6 ICMPv6": {ttIPv6(ttProtoICMPv6, ttICMP(128, "abc")), false, false, false, true, 40 + 2},
	} {
		t.Run(name, func(t *testing.T) {
			untouched := bytes.Clone(tt.packet)
			var addr Address
			if err := HelperCalcChecksums(tt.packet, &addr, 0); err != nil {
				t.Fatal(err)
			}
			if tt.ip && (ttSum(tt.packet[:20]) != 0 || binary.BigEndian.Uint16(tt.packet[10:]) == 0) {
				t.Errorf("the IPv4 header % x has no valid checksum", tt.packet[:20])
			}
			if ttTransportSum(tt.packet, tt.pseudo) != 0 || binary.BigEndian.Uint16(tt.packet[tt.transportAt:]) == 0 {
				t.Errorf("the packet % x has no valid checksum at %d", tt.packet, tt.transportAt)
			}
			if addr.IPChecksum() != tt.ip || addr.TCPChecksum() != tt.tcp || addr.UDPChecksum() != tt.udp {
				t.Errorf("the address says the IPv4, TCP and UDP checksums are valid: %v, %v, %v; want %v, %v, %v",
					addr.IPChecksum(), addr.TCPChecksum(), addr.UDPChecksum(), tt.ip, tt.tcp, tt.udp)
			}
			// The flags, a UINT64 that is all in its low word, leave every checksum out.
			packet := bytes.Clone(untouched)
			const none = HelperNoIPChecksum | HelperNoICMPChecksum | HelperNoICMPv6Checksum | HelperNoTCPChecksum | HelperNoUDPChecksum
			if err := HelperCalcChecksums(packet, nil, none); err != nil || !bytes.Equal(packet, untouched) {
				t.Errorf("with every checksum left out: %v, the packet\n% x, want it unchanged,\n% x", err, packet, untouched)
			}
		})
	}
}

func TestHelperCalcChecksumsFailsForWhatItCannotSum(t *testing.T) {
	fragment := ttIPv4(ttProtoUDP, ttUDP("abc"))
	fragment[6] = 0x20
	for name, packet := range map[string][]byte{"nil": nil, "half a header": ttIPv4(ttProtoUDP, nil)[:10], "a fragment": fragment} {
		if err := HelperCalcChecksums(packet, nil, 0); !errors.Is(err, syscall.EINVAL) {
			t.Errorf("%s = %v, want EINVAL", name, err)
		}
	}
}

func TestHelperHashPacketIsTheHashOfTheDLL(t *testing.T) {
	packet := ttIPv4(ttProtoUDP, ttUDP("abcd"))
	// What the amd64 DLL returns: the seed, and on 386 the hash, are two words each.
	for seed, want := range map[uint64]uint64{
		0:                  0x507e9de92d77b4f0,
		1:                  0x4abdd322c4a5cd05,
		1 << 32:            0x17a59fd079a18ecb,
		0x1122334455667788: 0x0a5436fbfd52beed,
	} {
		if got := HelperHashPacket(packet, seed); got != want {
			t.Errorf("HelperHashPacket with the seed %#x = %#x, want %#x", seed, got, want)
		}
	}
	other := ttIPv4(ttProtoUDP, ttUDP("abcd"))
	other[19] = 3
	if HelperHashPacket(other, 0) == HelperHashPacket(packet, 0) {
		t.Error("packets to different addresses have the same hash")
	}
	if got := HelperHashPacket(nil, 0) | HelperHashPacket(packet[:10], 1) | HelperHashPacket(make([]byte, 20), 1); got != 0 {
		t.Errorf("what is no packet has the hash %#x, want 0", got)
	}
}

func TestHelperCompileFilterReturnsAnObjectThatIsAFilter(t *testing.T) {
	packet, addr := ttIPv4(ttProtoUDP, ttUDP("abcd")), new(Address)
	for filter, match := range map[string]bool{
		"true": true, "false": false, "udp.DstPort == 53": true, "udp.DstPort == 54": false, "tcp": false,
		"ip.SrcAddr == 10.0.0.1 and udp.PayloadLength == 4": true, "udp.Payload[0] == 0x61": true,
	} {
		object, err := HelperCompileFilter(filter, LayerNetwork)
		if err != nil || !strings.HasPrefix(object, "@WinDiv_") {
			t.Errorf("HelperCompileFilter(%q) = %q, %v; want an object", filter, object, err)
			continue
		}
		for name, f := range map[string]string{"filter": filter, "object": object} {
			if got, err := HelperEvalFilter(f, packet, addr); got != match || err != nil {
				t.Errorf("HelperEvalFilter of the %s of %q = %v, %v; want %v", name, filter, got, err, match)
			}
		}
		text, err := HelperFormatFilter(filter, LayerNetwork)
		if fromObject, objectErr := HelperFormatFilter(object, LayerNetwork); err != nil || objectErr != nil || fromObject != text {
			t.Errorf("HelperFormatFilter(%q) = %q, %v; of its object %q, %v", filter, text, err, fromObject, objectErr)
		}
		if again, err := HelperCompileFilter(object, LayerNetwork); again != object || err != nil {
			t.Errorf("HelperCompileFilter of the object of %q = %q, %v; want the object %q", filter, again, err, object)
		}
	}
}

func TestHelperCompileFilterSaysWhereAFilterIsWrong(t *testing.T) {
	for _, tt := range []struct {
		filter string
		layer  Layer
		pos    int
		msg    string
	}{
		{"tcp.DstPort == 80 and bogus", LayerNetwork, 22, "Filter expression contains a bad token"},
		{"tcp.DstPort ==", LayerNetwork, 14, "Filter expression parse error"},
		{"", LayerNetwork, 0, "Filter expression parse error"},
		{"(tcp", LayerNetwork, 4, "Filter expression parse error"},
		{"tcp.DstPort == 80", LayerReflect, 0, "Filter expression contains a bad token for layer"},
	} {
		object, err := HelperCompileFilter(tt.filter, tt.layer)
		var filterErr *FilterError
		if !errors.As(err, &filterErr) || object != "" {
			t.Errorf("HelperCompileFilter(%q) = %q, %v; want a *FilterError", tt.filter, object, err)
			continue
		}
		if filterErr.Pos != tt.pos || filterErr.Msg != tt.msg {
			t.Errorf("HelperCompileFilter(%q) = %q at %d, want %q at %d", tt.filter, filterErr.Msg, filterErr.Pos, tt.msg, tt.pos)
		}
		if want := fmt.Sprintf("windivert: invalid filter at offset %d: %s", tt.pos, tt.msg); err.Error() != want {
			t.Errorf("HelperCompileFilter(%q) = %q, want %q", tt.filter, err.Error(), want)
		}
	}
}

func TestHelperEvalFilterTakesTheLayerAndTheFlagsOfTheAddress(t *testing.T) {
	packet := ttIPv4(ttProtoUDP, ttUDP("abcd"))
	outbound, loopback := new(Address), new(Address)
	outbound.SetOutbound(true)
	loopback.SetLoopback(true)
	for _, tt := range []struct {
		filter string
		addr   *Address
		want   bool
	}{
		{"outbound", outbound, true}, {"inbound", outbound, false}, {"loopback", outbound, false},
		{"outbound", loopback, false}, {"inbound", loopback, true}, {"loopback and udp", loopback, true},
	} {
		if got, err := HelperEvalFilter(tt.filter, packet, tt.addr); got != tt.want || err != nil {
			t.Errorf("HelperEvalFilter(%q) = %v, %v; want %v", tt.filter, got, err, tt.want)
		}
	}
	// A socket event has no packet.
	socket := new(Address)
	socket.SetLayer(LayerSocket)
	socket.SetEvent(EventSocketConnect)
	socket.Socket().ProcessID = 4242
	for filter, want := range map[string]bool{"processId == 4242": true, "processId == 1": false, "event == CONNECT": true, "event == BIND": false} {
		if got, err := HelperEvalFilter(filter, nil, socket); got != want || err != nil {
			t.Errorf("HelperEvalFilter(%q) of a socket event = %v, %v; want %v", filter, got, err, want)
		}
	}
	for name, tt := range map[string]struct {
		filter string
		packet []byte
		addr   *Address
	}{
		"a filter that does not compile": {"bogus", packet, outbound},
		"no address":                     {"true", packet, nil},
		"no packet at the network layer": {"true", nil, outbound},
		"what is no packet":              {"true", packet[:10], outbound},
		"a field of another layer":       {"processId == 1", packet, outbound},
		"an address of the other IP":     {"true", ttIPv6(ttProtoUDP, ttUDP("")), outbound},
	} {
		if got, err := HelperEvalFilter(tt.filter, tt.packet, tt.addr); got || err != windows.ERROR_INVALID_PARAMETER {
			t.Errorf("HelperEvalFilter with %s = %v, %v; want ERROR_INVALID_PARAMETER", name, got, err)
		}
	}
}

// ttWords returns addr as the data of a flow or of a socket holds an address.
func ttWords(addr netip.Addr) (words [4]uint32) {
	b := addr.As16()
	for i := range words {
		words[i] = binary.BigEndian.Uint32(b[12-4*i:])
	}
	return words
}

func TestHelperEvalFilterReadsTheAddressesOfAFlowLowWordFirst(t *testing.T) {
	if got, want := ttWords(netip.MustParseAddr("127.0.0.1")), [4]uint32{0x7f000001, 0x0000ffff, 0, 0}; got != want {
		t.Fatalf("127.0.0.1 in words is %#x, want %#x", got, want)
	}
	for _, tt := range []struct{ local, remote string }{{"10.0.0.1", "192.0.2.7"}, {"2001:db8::1", "1:2:3:4:5:6:7:8"}} {
		local, remote := netip.MustParseAddr(tt.local), netip.MustParseAddr(tt.remote)
		flow := new(Address)
		flow.SetLayer(LayerFlow)
		flow.SetEvent(EventFlowEstablished)
		flow.SetIPv6(local.Is6())
		data := flow.Flow()
		data.LocalAddr, data.RemoteAddr = ttWords(local), ttWords(remote)
		data.LocalPort, data.RemotePort, data.Protocol = 1234, 53, ttProtoUDP
		for filter, want := range map[string]bool{
			fmt.Sprintf("localAddr == %s and remoteAddr == %s", tt.local, tt.remote): true,
			fmt.Sprintf("localAddr == %s or remoteAddr == %s", tt.remote, tt.local):  false,
			"localPort == 1234 and remotePort == 53 and protocol == 17":              true,
			"localPort == 53 or remotePort == 1234":                                  false,
		} {
			if got, err := HelperEvalFilter(filter, nil, flow); got != want || err != nil {
				t.Errorf("HelperEvalFilter(%q) of a flow from %s to %s = %v, %v; want %v", filter, tt.local, tt.remote, got, err, want)
			}
		}
	}
}

func TestHelperFormatFilter(t *testing.T) {
	for filter, want := range map[string]string{
		"true": "true",
		"udp.DstPort == 53 and (ip.SrcAddr == 10.0.0.1 or ipv6)": "udp.DstPort = 53 and (ip.SrcAddr = 10.0.0.1 or ipv6)",
		"((tcp))":             "tcp",
		"not tcp":             "not tcp",
		"tcp.DstPort != 0x50": "tcp.DstPort != 80",
	} {
		if got, err := HelperFormatFilter(filter, LayerNetwork); got != want || err != nil {
			t.Errorf("HelperFormatFilter(%q) = %q, %v; want %q", filter, got, err, want)
		}
	}
	for _, filter := range []string{"", "bogus", "tcp.DstPort =="} {
		if got, err := HelperFormatFilter(filter, LayerNetwork); got != "" || err != windows.ERROR_INVALID_PARAMETER {
			t.Errorf("HelperFormatFilter(%q) = %q, %v; want ERROR_INVALID_PARAMETER", filter, got, err)
		}
	}
}

func TestHelpersTakeAFilterOfAnyLength(t *testing.T) {
	// A filter of as many tests as WinDivert takes, whose text is longer than the first buffer it is formatted to.
	var terms []string
	for i := range 250 {
		terms = append(terms, fmt.Sprintf("ipv6.SrcAddr == 2001:db8:1111:2222:3333:4444:5555:%x", 0x1000+i))
	}
	filter := strings.Join(terms, " or ")
	object, err := HelperCompileFilter(filter, LayerNetwork)
	if err != nil || len(object) < 4096 || len(object) >= objectMaxLen {
		t.Fatalf("HelperCompileFilter = an object of %d bytes, %v; want one of 4096 to %d", len(object), err, objectMaxLen)
	}
	text, err := HelperFormatFilter(object, LayerNetwork)
	if err != nil || len(text) < 2*4096 {
		t.Fatalf("HelperFormatFilter = %d bytes, %v; want more than the %d of two buffers", len(text), err, 2*4096)
	}
	for i, term := range strings.Split(text, " or ") {
		if want := strings.Replace(terms[i], "==", "=", 1); term != want {
			t.Fatalf("term #%d of the formatted filter is %q, want %q", i, term, want)
		}
	}
	packet := ttIPv6(ttProtoUDP, ttUDP(""))
	copy(packet[8:], []byte{0x20, 0x01, 0x0d, 0xb8, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55, 0x10, 0xf9})
	addr := new(Address)
	addr.SetIPv6(true)
	for name, f := range map[string]string{"filter": filter, "object": object, "text": text} {
		if got, err := HelperEvalFilter(f, packet, addr); !got || err != nil {
			t.Errorf("HelperEvalFilter of the %s = %v, %v; want a match of its last term", name, got, err)
		}
	}
	// More tests than WinDivert takes.
	terms = append(terms, terms[:7]...)
	var filterErr *FilterError
	if _, err := HelperCompileFilter(strings.Join(terms, " or "), LayerNetwork); !errors.As(err, &filterErr) || filterErr.Msg != "Filter expression too long" {
		t.Errorf("HelperCompileFilter of %d tests = %v, want a *FilterError that says it is too long", len(terms), err)
	}
}
