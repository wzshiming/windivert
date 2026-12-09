package windivert

// The exported API of the functions, pinned at compile time on every platform, with WinDivert or without.
var (
	_ func(string, Layer, int16, uint64) (*Handle, error)                           = Open
	_ func(*Handle, []byte, *Address) (int, error)                                  = (*Handle).Recv
	_ func(*Handle, []byte, *uint32, uint64, []Address, *uint32, *Overlapped) error = (*Handle).RecvEx
	_ func(*Handle, []byte, *Address) (int, error)                                  = (*Handle).Send
	_ func(*Handle, []byte, *uint32, uint64, []Address, *Overlapped) error          = (*Handle).SendEx
	_ func(*Handle, Shutdown) error                                                 = (*Handle).Shutdown
	_ func(*Handle) error                                                           = (*Handle).Close
	_ func(*Handle, Param, uint64) error                                            = (*Handle).SetParam
	_ func(*Handle, Param) (uint64, error)                                          = (*Handle).GetParam
	_ func([]byte, uint64) uint64                                                   = HelperHashPacket
	_ func([]byte, *Address, uint64) error                                          = HelperCalcChecksums
	_ func(string, Layer) (string, error)                                           = HelperCompileFilter
	_ func(string, []byte, *Address) (bool, error)                                  = HelperEvalFilter
	_ func(string, Layer) (string, error)                                           = HelperFormatFilter
	_ func() string                                                                 = Version
	_ error                                                                         = (*FilterError)(nil)
	// An Overlapped is the OVERLAPPED of Windows wherever it is.
	_ = Overlapped{Internal: 0, InternalHigh: 0, Offset: 0, OffsetHigh: 0, HEvent: 0}
)
