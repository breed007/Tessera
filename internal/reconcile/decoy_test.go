package reconcile

import (
	"context"
	"testing"
	"time"

	"github.com/breed007/Tessera/internal/deviceclass"
	"github.com/breed007/Tessera/internal/entity"
	"github.com/breed007/Tessera/internal/observation"
)

// The gateway that hosts a honeypot answers ARP for the honeypot's address,
// so a MAC binding for it is real. It must not pull the decoy onto the
// gateway: the gateway keeps its class and its own address, and the decoy
// stays a separate ip-keyed host holding the honeypot address.
func TestHoneypotNeverAttachesToTheGateway(t *testing.T) {
	ctx := context.Background()
	st := newStore(t)
	at := time.Date(2026, 1, 1, 12, 0, 0, 0, time.UTC)
	sink := observation.NewSink("fixture", st)
	const gwMAC, gwIP, honeypot = "00:00:5e:00:53:10", "192.0.2.1", "192.0.2.77"
	rec := func(src observation.Source, st observation.SubjectType, subject string, attr observation.Attribute, value string, conf int) {
		t.Helper()
		if _, err := sink.Record(ctx, src, st, subject, attr, value, conf, observation.At(at)); err != nil {
			t.Fatal(err)
		}
	}
	rec(observation.SourceUniFi, observation.SubjectMAC, gwMAC, observation.AttrIPBinding, gwIP, 90)
	rec(observation.SourceUniFi, observation.SubjectMAC, gwMAC, observation.AttrDeviceClass, "UniFi Gateway", 75)
	rec(observation.SourceActiveARP, observation.SubjectMAC, gwMAC, observation.AttrIPBinding, honeypot, 96)
	rec(observation.SourcePassiveARP, observation.SubjectMAC, gwMAC, observation.AttrIPBinding, honeypot, 96)
	rec(observation.SourceUniFi, observation.SubjectIPv4, honeypot, observation.AttrDeviceClass, deviceclass.Decoy, 95)
	rec(observation.SourceUniFi, observation.SubjectIPv4, honeypot, observation.AttrModel, "Gateway honeypot", 90)
	rec(observation.SourceActiveTCP, observation.SubjectIPv4, honeypot, observation.AttrOpenPort, "tcp/22", 85)

	if _, err := New(st, nil, Params{Now: func() time.Time { return at.Add(time.Minute) }}).Rebuild(ctx); err != nil {
		t.Fatal(err)
	}
	snap, err := st.LoadEntities(ctx)
	if err != nil {
		t.Fatal(err)
	}
	hosts := map[string]entity.Host{}
	for _, h := range snap.Hosts {
		hosts[h.StableID] = h
	}
	gw, ok := hosts["mac:"+gwMAC]
	if !ok {
		t.Fatalf("no gateway host: %+v", snap.Hosts)
	}
	if gw.DeviceClass != deviceclass.RouterGateway {
		t.Errorf("gateway relabeled: class %q", gw.DeviceClass)
	}
	decoy, ok := hosts["ip:"+honeypot]
	if !ok || decoy.DeviceClass != deviceclass.Decoy {
		t.Fatalf("the decoy is not its own ip-keyed host: %+v", hosts)
	}
	for _, a := range snap.Addresses {
		if a.IP == honeypot && (a.HostID == nil || *a.HostID != decoy.ID) {
			t.Errorf("the honeypot address is held by host %v, not the decoy", a.HostID)
		}
	}
	for _, s := range snap.Services {
		if s.Port == 22 && (s.HostID == nil || *s.HostID != decoy.ID) {
			t.Errorf("the honeypot's port landed on host %v, not the decoy", s.HostID)
		}
	}
}
