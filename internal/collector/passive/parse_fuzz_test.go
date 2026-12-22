package passive

import (
	"net"
	"testing"

	"github.com/gopacket/gopacket"
	"github.com/gopacket/gopacket/layers"
)

// The passive sensor decodes whatever arrives on the wire. These targets call
// the decoders directly, without the per-frame recover in Sensor.parse, so a
// panic in a decoder (ours or gopacket's) fails here instead of hiding behind
// it. Seeds are synthetic: documentation MACs and RFC 5737 addresses.

func fuzzSeedFrames(f *testing.F) [][]byte {
	f.Helper()
	mac, _ := net.ParseMAC("00:00:5e:00:53:01")
	frame := func(srcPort, dstPort int, app gopacket.SerializableLayer) []byte {
		eth := &layers.Ethernet{SrcMAC: mac, DstMAC: net.HardwareAddr{0xff, 0xff, 0xff, 0xff, 0xff, 0xff}, EthernetType: layers.EthernetTypeIPv4}
		ip := &layers.IPv4{Version: 4, TTL: 64, Protocol: layers.IPProtocolUDP, SrcIP: net.IPv4(192, 0, 2, 10).To4(), DstIP: net.IPv4(255, 255, 255, 255)}
		udp := &layers.UDP{SrcPort: layers.UDPPort(srcPort), DstPort: layers.UDPPort(dstPort)}
		_ = udp.SetNetworkLayerForChecksum(ip)
		buf := gopacket.NewSerializeBuffer()
		if err := gopacket.SerializeLayers(buf, gopacket.SerializeOptions{FixLengths: true, ComputeChecksums: true}, eth, ip, udp, app); err != nil {
			f.Fatal(err)
		}
		return buf.Bytes()
	}
	dhcp := &layers.DHCPv4{
		Operation: layers.DHCPOpReply, HardwareType: layers.LinkTypeEthernet, HardwareLen: 6,
		ClientHWAddr: mac, YourClientIP: net.IPv4(192, 0, 2, 50).To4(),
		Options: layers.DHCPOptions{
			layers.NewDHCPOption(layers.DHCPOptMessageType, []byte{byte(layers.DHCPMsgTypeAck)}),
			layers.NewDHCPOption(layers.DHCPOptHostname, []byte("lab-host")),
			layers.NewDHCPOption(layers.DHCPOptParamsRequest, []byte{1, 3, 6, 15}),
		},
	}
	dns := &layers.DNS{QR: true, Answers: []layers.DNSResourceRecord{{
		Name: []byte("lab-host.local"), Type: layers.DNSTypeA, Class: layers.DNSClassIN, IP: net.IPv4(192, 0, 2, 11).To4(),
	}}}
	ssdp := gopacket.Payload("NOTIFY * HTTP/1.1\r\nSERVER: ExampleOS/1.0 UPnP/1.0\r\nNT: urn:schemas-upnp-org:device:MediaServer:1\r\n\r\n")
	return [][]byte{frame(67, 68, dhcp), frame(5353, 5353, dns), frame(1900, 1900, ssdp), frame(137, 137, gopacket.Payload(make([]byte, 50)))}
}

// FuzzParsePacket decodes whole Ethernet frames.
func FuzzParsePacket(f *testing.F) {
	for _, b := range fuzzSeedFrames(f) {
		f.Add(b)
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		parsePacket(b, now, AllProtocols())
	})
}

// FuzzUDPPayloads hands one UDP payload to each protocol handler, which
// reaches the decoders far faster than whole frames do.
func FuzzUDPPayloads(f *testing.F) {
	for _, b := range fuzzSeedFrames(f) {
		if len(b) > 42 {
			f.Add(b[42:]) // Ethernet (14) + IPv4 (20) + UDP (8)
		}
	}
	f.Add([]byte{1, 1, 255, 0})
	f.Fuzz(func(t *testing.T, b []byte) {
		const src, ip = "00:00:5e:00:53:02", "192.0.2.12"
		handleDHCPv4(b, now)
		handleDHCPv6(b, src, now)
		handleMDNS(b, src, ip, now)
		handleSSDP(b, src, ip, now)
		handleNBNS(b, src, ip, now)
	})
}
