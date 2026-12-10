package active

import (
	"bufio"
	"bytes"
	"context"
	"crypto/tls"
	"errors"
	"net"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/breed007/Tessera/internal/observation"
)

// Identity probes (2.0 E4): read an identifier the device publishes about
// itself, so a host with no MAC (any host on a routed VLAN) keeps one identity
// when its address changes. Each returns a ready-made device_id value (see
// observation/deviceid.go) and records nothing it was not handed.
//
// Budget, per alive host per sweep:
//   - SSH: one connection to 22, and only when the scan found 22 open.
//   - TLS: one handshake per port in tlsIdentityPorts that the scan found
//     open. With the default port list that is 443 and 8006 at most.
//   - SSDP: one datagram to UDP 1900, answered or not.
//
// Every one of them goes through the sender, so a no-probe exclusion stops it
// at the point of send like any other technique.

// errHostKeyCaptured ends the SSH exchange once the host key is in hand.
var errHostKeyCaptured = errors.New("active: host key captured")

// sshHostKeyAlgorithms is the order the probe asks for host key types. A
// server with several keys presents the first type both sides support, so a
// fixed order is what makes the fingerprint the same every sweep. Ed25519
// first: it is what current OpenSSH generates by default and every server
// since OpenSSH 6.5 has one.
var sshHostKeyAlgorithms = []string{
	ssh.KeyAlgoED25519,
	ssh.KeyAlgoECDSA256, ssh.KeyAlgoECDSA384, ssh.KeyAlgoECDSA521,
	ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256, ssh.KeyAlgoRSA,
}

// probeSSHHostKey runs an SSH key exchange (RFC 4253 §7–8) far enough to
// receive the server's host key, and stops.
//
// What goes on the wire: the version string, KEXINIT, and the client's
// ephemeral key-exchange value. The server answers with its host key and a
// signature over the exchange hash; the library checks that signature before
// handing the key over, so the server has proved it holds the private half.
// The callback then returns an error, which ends the handshake before NEWKEYS:
// no service request, no user name, no authentication of any kind is ever
// sent. On the server this reads as a connection closed before
// authentication, the same as a key scan.
func probeSSHHostKey(ctx context.Context, s *sender, ip string, port int, timeout time.Duration) string {
	conn, err := s.dial(ctx, "tcp", ip, port, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))

	var wire []byte
	cfg := &ssh.ClientConfig{
		ClientVersion:     "SSH-2.0-Tessera",
		HostKeyAlgorithms: sshHostKeyAlgorithms,
		HostKeyCallback: func(_ string, _ net.Addr, key ssh.PublicKey) error {
			wire = key.Marshal()
			return errHostKeyCaptured
		},
	}
	c, chans, reqs, err := ssh.NewClientConn(conn, conn.RemoteAddr().String(), cfg)
	if err == nil {
		// Unreachable: the callback always refuses. Close rather than trust it.
		go ssh.DiscardRequests(reqs)
		go func() {
			for ch := range chans {
				_ = ch.Reject(ssh.Prohibited, "")
			}
		}()
		_ = c.Close()
		return ""
	}
	if wire == nil {
		return ""
	}
	return observation.SSHFingerprintID(wire)
}

// tlsIdentityPorts are the TLS ports worth reading a certificate from, in the
// order tried. 443 is HTTPS; 8443 and 9443 are the common alternates; 8006 is
// the Proxmox VE web interface; 5001 is the HTTPS port NAS web interfaces
// commonly use. Only ports the scan already found open are tried.
var tlsIdentityPorts = []int{443, 8443, 9443, 8006, 5001}

// probeTLSLeaf completes a TLS handshake on ip:port and returns the identifier
// of the leaf certificate the server presented, if it is self-signed.
//
// Only the leaf is recorded, and only when it is self-signed (its issuer is
// its own subject and its own key verifies its signature). A device that
// generates its certificate on first boot keeps it for years, which makes it
// an identifier. A certificate from a CA is not one: a public CA's leaf is
// replaced every few months, a wildcard is installed on many hosts on purpose,
// and a private CA's leaf (a hypervisor cluster's, for one) changes on renewal.
//
// No SNI is sent (the target is an address), nothing is verified against a
// trust store (the point is to read the certificate, not to trust it), and no
// application data is written: the connection is closed as soon as the
// handshake completes.
func probeTLSLeaf(ctx context.Context, s *sender, ip string, port int, timeout time.Duration) string {
	conn, err := s.dial(ctx, "tcp", ip, port, timeout)
	if err != nil {
		return ""
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true}) //nolint:gosec // read the certificate, never trust it; see above
	if err := tc.HandshakeContext(ctx); err != nil {
		return ""
	}
	defer tc.Close()
	certs := tc.ConnectionState().PeerCertificates
	if len(certs) == 0 {
		return ""
	}
	leaf := certs[0]
	if !bytes.Equal(leaf.RawIssuer, leaf.RawSubject) {
		return ""
	}
	// CheckSignatureFrom would demand the CA flag, which many device
	// certificates do not set; what matters is that the leaf's own key signed it.
	if leaf.CheckSignature(leaf.SignatureAlgorithm, leaf.RawTBSCertificate, leaf.Signature) != nil {
		return ""
	}
	return observation.TLSFingerprintID(leaf.Raw)
}

// probeSSDPUDN asks one host for its UPnP root device and returns the UDN of
// each root device that answered.
//
// The search target is upnp:rootdevice, so each root device answers once,
// and the response's USN header is "uuid:<device-UUID>::upnp:rootdevice"
// (UPnP Device Architecture 1.1, search response). The device UUID in the USN
// is the UDN its description document states, so there is no need to fetch the
// description: measured 2026-12-10 on the QA network, the one routed device
// that answered a unicast search gave the same UUID in both places.
//
// The socket is connected to ip:1900, so only a reply from that address and
// port is read. A device that answers from another port is not heard; that is
// a gap, not a wrong answer.
func probeSSDPUDN(ctx context.Context, s *sender, ip string, port int, timeout time.Duration) []string {
	conn, err := s.dial(ctx, "udp", ip, port, timeout)
	if err != nil {
		return nil
	}
	defer conn.Close()
	if _, err := conn.Write(ssdpRootSearch()); err != nil {
		return nil
	}
	_ = conn.SetReadDeadline(time.Now().Add(timeout))
	seen := map[string]bool{}
	var out []string
	buf := make([]byte, 2048)
	for { // until the read deadline; duplicates are dropped
		n, err := conn.Read(buf)
		if err != nil {
			break
		}
		if id, ok := udnFromSSDPResponse(buf[:n]); ok && !seen[id] {
			seen[id] = true
			out = append(out, id)
		}
	}
	return out
}

// ssdpRootSearch is a unicast M-SEARCH for root devices, in the form measured
// to draw an answer on the QA network (2026-12-10): the same headers as the
// multicast search, sent to one host.
func ssdpRootSearch() []byte {
	return []byte("M-SEARCH * HTTP/1.1\r\n" +
		"HOST: 239.255.255.250:1900\r\n" +
		"MAN: \"ssdp:discover\"\r\n" +
		"MX: 1\r\n" +
		"ST: upnp:rootdevice\r\n\r\n")
}

// udnFromSSDPResponse reads the USN header of a search response. Only a
// response that says it describes a root device is used: an embedded device
// or a service has a USN of its own.
func udnFromSSDPResponse(b []byte) (string, bool) {
	sc := bufio.NewScanner(bytes.NewReader(b))
	first := true
	var usn, st string
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if first {
			if !strings.HasPrefix(strings.ToUpper(line), "HTTP/1.1 200") {
				return "", false
			}
			first = false
			continue
		}
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		switch strings.ToUpper(strings.TrimSpace(k)) {
		case "USN":
			usn = strings.TrimSpace(v)
		case "ST":
			st = strings.TrimSpace(v)
		}
	}
	uuid, rest, _ := strings.Cut(usn, "::")
	if !strings.EqualFold(rest, "upnp:rootdevice") && !strings.EqualFold(st, "upnp:rootdevice") {
		return "", false
	}
	return observation.UDNID(uuid)
}

// recordDeviceIDs runs the identity probes the scan justifies and records each
// identifier found.
func (p *Prober) recordDeviceIDs(ctx context.Context, sink *observation.Sink, ipStr string, open map[int]bool) {
	rec := func(src observation.Source, id string) {
		conf := observation.ConfDeviceIDMedium
		if observation.DeviceIDHigh(id) {
			conf = observation.ConfDeviceIDHigh
		}
		p.record(ctx, sink, emit{src, observation.SubjectIPv4, ipStr, observation.AttrDeviceID, id, conf})
	}
	if p.limiter.wait(ctx) != nil {
		return
	}
	for _, id := range probeSSDPUDN(ctx, p.send, ipStr, 1900, p.udpTimeout) {
		rec(observation.SourceActiveSSDP, id)
	}
	if open[22] && p.limiter.wait(ctx) == nil {
		if id := probeSSHHostKey(ctx, p.send, ipStr, 22, p.identityTimeout); id != "" {
			rec(observation.SourceActiveSSH, id)
		}
	}
	for _, port := range tlsIdentityPorts {
		if !open[port] {
			continue
		}
		if p.limiter.wait(ctx) != nil {
			return
		}
		if id := probeTLSLeaf(ctx, p.send, ipStr, port, p.identityTimeout); id != "" {
			rec(observation.SourceActiveTLS, id)
		}
	}
}
