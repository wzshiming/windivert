// Package windivert wraps WinDivert, the Windows packet capture and injection driver, with its binaries embedded: a
// program that imports the package needs no WinDivert.dll or WinDivert driver beside it.
//
// The functions, types and constants are those of windivert.h under Go names: WinDivertOpen is Open, which returns a
// Handle whose methods are the functions that take one, WinDivertHelperXxx is HelperXxx, WINDIVERT_ADDRESS is Address
// and WINDIVERT_FLAG_SNIFF is FlagSniff. The package has those that take the driver or the DLL: handles, checksums,
// filters and the hash of a packet. It leaves out what Go and its libraries do themselves, which is the headers of a
// packet and their parsing, byte order and the text of an address.
//
//	h, err := windivert.Open("outbound and tcp.DstPort == 80", windivert.LayerNetwork, 0, windivert.FlagSniff)
//	if err != nil {
//		return err
//	}
//	defer h.Close()
//
//	packet := make([]byte, windivert.MTUMax)
//	var addr windivert.Address
//	for {
//		n, err := h.Recv(packet, &addr)
//		if err != nil {
//			return err
//		}
//		// packet[:n] is an IPv4 or IPv6 packet, and addr says where it was captured.
//		...
//	}
//
// On first use the package writes the DLL and the driver to a directory of their own under os.TempDir, unless they are
// there already, and loads the DLL from it; the DLL installs the driver from beside itself when the first handle is
// opened, which needs an elevated process. A failure of any of this is the error of the function called, and the next
// call tries again. HelperHashPacket, which has no error to return it in, returns 0.
//
// The package builds on every platform, with the same functions. WinDivert itself is built for windows/386 and
// windows/amd64 only: anywhere else, a program carries no WinDivert files, every function that needs WinDivert returns
// an error that is errors.ErrUnsupported, and HelperHashPacket returns 0.
package windivert
