package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
	"github.com/breed007/Tessera/internal/store"
)

const gwMAC, gwIP, honeypot, laptopMAC = "00:00:5e:00:53:10", "192.0.2.1", "192.0.2.77", "00:00:5e:00:53:21"

var hpT0 = time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)

type honeypotLog struct {
	t    *testing.T
	st   store.Store
	sink *observation.Sink
}

func newHoneypotLog(t *testing.T) *honeypotLog {
	st := newStore(t)
	return &honeypotLog{t: t, st: st, sink: observation.NewSink("fixture", st)}
}

func (l *honeypotLog) rec(at time.Time, src observation.Source, st observation.SubjectType, subject string, attr observation.Attribute, value string, conf int) {
	l.t.Helper()
	if _, err := l.sink.Record(context.Background(), src, st, subject, attr, value, conf, observation.At(at)); err != nil {
		l.t.Fatal(err)
	}
}

// declare writes what one poll writes for an enabled honeypot.
func (l *honeypotLog) declare(at time.Time) {
	l.rec(at, observation.SourceUniFi, observation.SubjectIPv4, honeypot, observation.AttrDeviceClass, deviceclass.Decoy, 95)
	l.rec(at, observation.SourceUniFi, observation.SubjectIPv4, honeypot, observation.AttrModel, "Gateway honeypot", 90)
}

// exclude stands in for the controller sync: the live controller exclusion.
func (l *honeypotLog) exclude() {
	l.t.Helper()
	if _, err := l.st.AddExclusion(context.Background(), entity.Exclusion{Target: honeypot, Kind: entity.TargetIP,
		Reach: entity.ReachNoProbe, Origin: entity.OriginController, CreatedAt: hpT0, CreatedBy: "controller:unifi"}); err != nil {
		l.t.Fatal(err)
	}
}

// gatewayARP is the gateway answering ARP for the honeypot address.
func (l *honeypotLog) gatewayARP(at time.Time) {
	l.rec(at, observation.SourceUniFi, observation.SubjectMAC, gwMAC, observation.AttrIPBinding, gwIP, 90)
	l.rec(at, observation.SourceUniFi, observation.SubjectMAC, gwMAC, observation.AttrDeviceClass, "UniFi Gateway", 75)
	l.rec(at, observation.SourceActiveARP, observation.SubjectMAC, gwMAC, observation.AttrIPBinding, honeypot, 96)
	l.rec(at, observation.SourcePassiveARP, observation.SubjectMAC, gwMAC, observation.AttrIPBinding, honeypot, 96)
}

type folded struct {
	hosts map[string]entity.Host
	snap  entity.Snapshot
}

func (l *honeypotLog) fold(now time.Time) folded {
	l.t.Helper()
	ctx := context.Background()
	if _, err := New(l.st, nil, Params{Now: func() time.Time { return now }}).Rebuild(ctx); err != nil {
		l.t.Fatal(err)
	}
	snap, err := l.st.LoadEntities(ctx)
	if err != nil {
		l.t.Fatal(err)
	}
	f := folded{hosts: map[string]entity.Host{}, snap: snap}
	for _, h := range snap.Hosts {
		f.hosts[h.StableID] = h
	}
	return f
}

// holder returns the stable ids of the hosts holding the honeypot address
// and its port 22.
func (f folded) holder() (addr, port string) {
	ids := map[int64]string{}
	for _, h := range f.snap.Hosts {
		ids[h.ID] = h.StableID
	}
	for _, a := range f.snap.Addresses {
		if a.IP == honeypot && a.HostID != nil {
			addr = ids[*a.HostID]
		}
	}
	for _, s := range f.snap.Services {
		if s.Port == 22 && s.HostID != nil {
			port = ids[*s.HostID]
		}
	}
	return addr, port
}

// assertHoneypotStandsAlone checks the gateway keeps its class and the
// honeypot is its own ip-keyed decoy host holding its address and port.
func (l *honeypotLog) assertHoneypotStandsAlone(f folded) {
	l.t.Helper()
	gw, ok := f.hosts["mac:"+gwMAC]
	if !ok {
		l.t.Fatalf("no gateway host: %+v", f.snap.Hosts)
	}
	if gw.DeviceClass != deviceclass.RouterGateway {
		l.t.Errorf("gateway relabeled: class %q", gw.DeviceClass)
	}
	if d, ok := f.hosts["ip:"+honeypot]; !ok || d.DeviceClass != deviceclass.Decoy {
		l.t.Fatalf("the decoy is not its own ip-keyed host: %+v", f.hosts)
	}
	if addr, port := f.holder(); addr != "ip:"+honeypot || port != "ip:"+honeypot {
		l.t.Errorf("honeypot address held by %q, port 22 by %q; want both on the decoy", addr, port)
	}
}

// The gateway that hosts a honeypot answers ARP for the honeypot's address,
// so a MAC binding for it is real. It must not pull the decoy onto the
// gateway while the controller declares the honeypot.
func TestHoneypotNeverAttachesToTheGateway(t *testing.T) {
	l := newHoneypotLog(t)
	l.exclude()
	l.gatewayARP(hpT0)
	l.declare(hpT0)
	l.rec(hpT0, observation.SourceActiveTCP, observation.SubjectIPv4, honeypot, observation.AttrOpenPort, "tcp/22", 85)
	l.assertHoneypotStandsAlone(l.fold(hpT0.Add(time.Minute)))
}

// A honeypot that presents the gateway's own SSH host key must not be keyed
// on it (2.0 E4): the key is anchored to the gateway's MAC, so it would pull
// the decoy onto the gateway the way ARP would. A UDN only the honeypot
// shows does not key it either.
func TestHoneypotIsNotKeyedOnIdentifiers(t *testing.T) {
	l := newHoneypotLog(t)
	key := observation.SSHFingerprintID([]byte("decoy test gateway host key"))
	l.exclude()
	l.gatewayARP(hpT0)
	l.declare(hpT0)
	l.rec(hpT0, observation.SourceActiveSSH, observation.SubjectIPv4, gwIP, observation.AttrDeviceID, key, observation.ConfDeviceIDMedium)
	later := hpT0.Add(time.Hour)
	l.rec(later, observation.SourceActiveTCP, observation.SubjectIPv4, honeypot, observation.AttrOpenPort, "tcp/22", 85)
	l.rec(later, observation.SourceActiveSSH, observation.SubjectIPv4, honeypot, observation.AttrDeviceID, key, observation.ConfDeviceIDMedium)
	l.rec(later, observation.SourceActiveSSDP, observation.SubjectIPv4, honeypot, observation.AttrDeviceID,
		"udn:00000000-0000-4000-8000-000000000077", observation.ConfDeviceIDHigh)
	now := later.Add(time.Minute)
	l.assertHoneypotStandsAlone(l.fold(now))
	snap, err := New(l.st, nil, Params{Now: func() time.Time { return now }}).Replay(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if len(snap.SharedDeviceIDs) != 0 {
		t.Errorf("bait from the honeypot made %v shared", snap.SharedDeviceIDs)
	}
}

// A controller outage: no polls for a month, the exclusion persists, and so
// does the guard. Fresh ARP from the gateway still cannot claim the address.
func TestHoneypotGuardHoldsThroughAControllerOutage(t *testing.T) {
	l := newHoneypotLog(t)
	l.exclude()
	l.declare(hpT0)
	later := hpT0.Add(30 * 24 * time.Hour)
	l.gatewayARP(later)
	l.rec(later, observation.SourceActiveTCP, observation.SubjectIPv4, honeypot, observation.AttrOpenPort, "tcp/22", 85)
	l.assertHoneypotStandsAlone(l.fold(later.Add(time.Minute)))
}

// The controller dropped the honeypot (its exclusion is gone) and a laptop
// took the address a month later. The laptop owns the address and its port,
// and the old declaration does not label it a decoy.
func TestRemovedHoneypotAddressCanBelongToADevice(t *testing.T) {
	l := newHoneypotLog(t)
	l.declare(hpT0) // no exclusion: the controller sync has removed it
	later := hpT0.Add(30 * 24 * time.Hour)
	l.rec(later, observation.SourceUniFi, observation.SubjectMAC, laptopMAC, observation.AttrIPBinding, honeypot, 90)
	l.rec(later, observation.SourceActiveTCP, observation.SubjectIPv4, honeypot, observation.AttrOpenPort, "tcp/22", 85)
	f := l.fold(later.Add(time.Minute))

	if addr, port := f.holder(); addr != "mac:"+laptopMAC || port != "mac:"+laptopMAC {
		t.Errorf("address held by %q, port 22 by %q; want both on the laptop", addr, port)
	}
	if h := f.hosts["mac:"+laptopMAC]; h.DeviceClass == deviceclass.Decoy || h.Model != "" {
		t.Errorf("the laptop inherited the old declaration: class %q, model %q", h.DeviceClass, h.Model)
	}
	if d, ok := f.hosts["ip:"+honeypot]; ok {
		t.Errorf("a leftover decoy host remains: %+v", d)
	}
}

// The same database folds the same way on every replay with a pinned clock,
// which is what `tessera diff` relies on.
func TestHoneypotGuardIsDeterministic(t *testing.T) {
	l := newHoneypotLog(t)
	l.exclude()
	l.gatewayARP(hpT0)
	l.declare(hpT0)
	now := hpT0.Add(time.Hour)
	a, b := l.fold(now), l.fold(now)
	addrA, portA := a.holder()
	addrB, portB := b.holder()
	if addrA != addrB || portA != portB || len(a.hosts) != len(b.hosts) {
		t.Errorf("two replays differ: %q/%q vs %q/%q", addrA, portA, addrB, portB)
	}
}
