package windivert_test

import (
	"log"

	"github.com/wzshiming/windivert"
)

// Log the DNS queries the machine sends, and send them on. The example builds on every platform; where there is no
// WinDivert, Open returns an error that is errors.ErrUnsupported.
func ExampleOpen() {
	h, err := windivert.Open("outbound and udp.DstPort == 53", windivert.LayerNetwork, 0, 0)
	if err != nil {
		log.Print(err)
		return
	}
	defer h.Close()

	packet := make([]byte, windivert.MTUMax)
	var addr windivert.Address
	for {
		n, err := h.Recv(packet, &addr)
		if err != nil {
			log.Print(err) // windows.ERROR_NO_DATA once h is shut down or closed
			return
		}
		// The packet starts with its IPv4 or IPv6 header, as it is on the network.
		log.Printf("a DNS query in an IPv%d packet of %d bytes", packet[0]>>4, n)
		// The handle took the packet off the network; send it on. After changing a packet,
		// call windivert.HelperCalcChecksums(packet[:n], &addr, 0) first.
		if _, err := h.Send(packet[:n], &addr); err != nil {
			log.Print(err)
			return
		}
	}
}
