package winbarrier

import (
	"errors"
	"testing"
)

func TestVolumeBinding(t *testing.T) {
	a := `\\?\Volume{12345678-1234-abcd-9876-123456789abc}\`
	b := `\\?\Volume{12345678-1234-abcd-9876-123456789abd}\`
	pa, e := PipeName(a)
	if e != nil || pa != `\\.\pipe\EvaFk1HyperFlush-v1-12345678-1234-abcd-9876-123456789abc` {
		t.Fatal(pa, e)
	}
	pb, e := PipeName(b)
	if e != nil || pa == pb {
		t.Fatal(pb, e)
	}
	for _, v := range []string{`C:\`, `\\server\c$`, a + `file`, a[:len(a)-1], `\\?\GLOBALROOT\Device\HarddiskVolume1\`} {
		if _, e := PipeName(v); e == nil {
			t.Fatal("invalid volume", v)
		}
	}
}
func TestSID(t *testing.T) {
	if !ValidAccountSID("S-1-5-21-1-2-3-1001") {
		t.Fatal("account rejected")
	}
	for _, s := range []string{"WD", "S-1-5-18", "S-1-5-32-544", "S-1-5-21-1-2-3-1001)(A;;FA;;;WD", "S-1-5-21-1-2-3-01001", "S-1-5-21-4294967296-2-3-1001"} {
		if ValidAccountSID(s) {
			t.Fatal(s)
		}
	}
}
func TestAcknowledgement(t *testing.T) {
	r := MakeRequest([16]byte{5})
	calls := 0
	flush := func() error { calls++; return nil }
	for _, b := range [][]byte{nil, r[:16], append(r[:], 0), append([]byte{2}, r[1:]...)} {
		if _, e := MakeReply(b, flush); e == nil {
			t.Fatal("accepted invalid request")
		}
	}
	if calls != 0 {
		t.Fatal("invalid request flushed")
	}
	reply, e := MakeReply(r[:], flush)
	if e != nil || calls != 1 || CheckReply(r, reply[:]) != nil {
		t.Fatal("valid refused", e)
	}
	bad, e := MakeReply(r[:], func() error { return errors.New("disk") })
	if e == nil || CheckReply(r, bad[:]) == nil {
		t.Fatal("accepted failed flush")
	}
	other := MakeRequest([16]byte{6})
	if CheckReply(other, reply[:]) == nil || CheckReply(r, reply[:17]) == nil {
		t.Fatal("accepted stale or short reply")
	}
}

func TestTwoPrincipalACL(t *testing.T) {
	a, b := "S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-1002"
	got, e := ServiceSDDL([]string{a, b})
	if e != nil || got != "O:SYD:P(A;;FA;;;SY)(A;;0x12018b;;;"+a+")(A;;0x12018b;;;"+b+")" {
		t.Fatal(got, e)
	}
	for _, bad := range [][]string{nil, {a, a}, {a, "WD"}, {a, "S-1-5-18"}, {a, b, a}} {
		if _, e := ServiceSDDL(bad); e == nil {
			t.Fatal("accepted invalid principal list", bad)
		}
	}
	if _, e := ServiceSDDL([]string{a}); e != nil {
		t.Fatal(e)
	}
}
