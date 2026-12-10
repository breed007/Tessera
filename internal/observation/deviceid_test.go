package observation

import "testing"

func TestNormalizeDeviceID(t *testing.T) {
	ssh := SSHFingerprintID([]byte("k"))
	tls := TLSFingerprintID([]byte("c"))
	cases := []struct {
		in, want string
	}{
		{"udn:2FAC1234-31F8-11B4-A222-08002B34C003", "udn:2fac1234-31f8-11b4-a222-08002b34c003"},
		{"hap:00:00:5E:00:53:A3", "hap:00:00:5e:00:53:a3"},
		{ssh, ssh},
		{tls, tls},
		// Refused, never repaired: each of these would be a wrong key.
		{"udn:uuid:2fac1234-31f8-11b4-a222-08002b34c003", ""}, // the uuid: prefix is stripped by UDNID, not here
		{"udn:not-a-uuid", ""},
		{"hap:00:00:5e:00:53", ""},
		{"sshfp:MD5:aa:bb", ""},
		{"sshfp:SHA256:short", ""},
		{"tlsfp:xyz", ""},
		{"mac:00:00:5e:00:53:01", ""}, // a MAC is an identity key, but not a device_id
		{"ip:192.0.2.1", ""},
		{"nothing", ""},
	}
	for _, c := range cases {
		got, err := NormalizeDeviceID(c.in)
		if c.want == "" {
			if err == nil {
				t.Errorf("NormalizeDeviceID(%q) = %q, want an error", c.in, got)
			}
			continue
		}
		if err != nil || got != c.want {
			t.Errorf("NormalizeDeviceID(%q) = %q, %v; want %q", c.in, got, err, c.want)
		}
	}
}

func TestUDNIDFromUSN(t *testing.T) {
	if got, ok := UDNID("uuid:2FAC1234-31F8-11B4-A222-08002B34C003"); !ok || got != "udn:2fac1234-31f8-11b4-a222-08002b34c003" {
		t.Errorf("UDNID = %q, %v", got, ok)
	}
	if _, ok := UDNID("2fac1234-31f8-11b4-a222-08002b34c003"); ok {
		t.Error("a UDN without the uuid: prefix is not a UDN")
	}
}

func TestDeviceIDValidation(t *testing.T) {
	base := Observation{Source: SourceActiveSSDP, CollectorID: "t", SubjectType: SubjectIPv4, Subject: "192.0.2.1",
		Attribute: AttrDeviceID, Value: "udn:2fac1234-31f8-11b4-a222-08002b34c003", Confidence: 90}
	base.ObservedAt = base.ObservedAt.AddDate(2026, 0, 0)
	if err := base.Validate(); err != nil {
		t.Fatalf("valid device_id refused: %v", err)
	}
	bad := base
	bad.Value = "udn:junk"
	if bad.Validate() == nil {
		t.Error("a malformed device_id entered the log")
	}
	host := base
	host.SubjectType, host.Subject, host.Attribute, host.Value = SubjectHost, "junk", AttrNotes, "n"
	if host.Validate() == nil {
		t.Error("a host subject that names no identifier entered the log")
	}
	mark := base
	mark.Source, mark.SubjectType, mark.Subject = SourceReconcile, SubjectHost, base.Value
	mark.Attribute, mark.Value = AttrDeviceIDShared, "true"
	if err := mark.Validate(); err != nil {
		t.Errorf("the reconciler's shared mark refused: %v", err)
	}
	forged := mark
	forged.Source = SourceManual
	if forged.Validate() == nil {
		t.Error("a shared mark from another source entered the log")
	}
}

// The nil UUID and other placeholders name no device: firmware that ships
// one gives every unit the same value.
func TestPlaceholderUDNsRefused(t *testing.T) {
	for _, in := range []string{
		"uuid:00000000-0000-0000-0000-000000000000",
		"uuid:ffffffff-ffff-ffff-ffff-ffffffffffff",
		"uuid:11111111-1111-1111-1111-111111111111",
	} {
		if got, ok := UDNID(in); ok {
			t.Errorf("UDNID(%q) = %q, want refused", in, got)
		}
	}
	if _, err := NormalizeDeviceID("udn:00000000-0000-0000-0000-000000000000"); err == nil {
		t.Error("the nil UUID normalized as a device id")
	}
	if _, ok := HAPID("00:00:00:00:00:00"); ok {
		t.Error("an all-zero HomeKit id accepted")
	}
}
