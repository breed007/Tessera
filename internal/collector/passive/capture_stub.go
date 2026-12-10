//go:build !pcap

package passive

// openCapture in the default build has no libpcap dependency and cannot capture.
// The sensor handles this by logging and idling, so a pure-Go binary still runs
// the rest of Tessera; capture-enabled deployments build with -tags pcap.
func openCapture(_ CaptureConfig) (captureHandle, error) {
	return nil, ErrNoPcap
}

// CaptureBuilt reports whether this binary can capture packets. The released
// binaries cannot (2.0 E6 lists that among what the install cannot see).
const CaptureBuilt = false
