package main

import (
	"bytes"
	"io"
	"testing"
)

func fixture() config {
	return config{Instance: "test-one", AppSID: "S-1-5-21-1-2-3-1001", SignerSID: "S-1-5-21-1-2-3-1002", Binary: `C:\trusted\eva-signerd.exe`, Key: `C:\private\id.key`, Unlock: `C:\private\unlock`, Audit: `C:\private\audit`}
}
func TestExactArguments(t *testing.T) {
	c := fixture()
	for _, m := range []byte{modeCheck, modeClient, modeServer} {
		a, e := c.args(m)
		if e != nil {
			t.Fatal(e)
		}
		got, e := c.mode(a)
		if e != nil || got != m {
			t.Fatal(got, e)
		}
		for i := range a {
			b := append([]string(nil), a...)
			b[i] += "!"
			if _, e = c.mode(b); e == nil {
				t.Fatal("accepted mutation", i)
			}
		}
		if _, e = c.mode(append(a, "extra")); e == nil {
			t.Fatal("extra args")
		}
	}
	if _, e := c.args(255); e == nil {
		t.Fatal("bad mode")
	}
}
func TestPrincipalPolicy(t *testing.T) {
	c := fixture()
	s, e := c.sddl()
	if e != nil || s != "O:"+c.SignerSID+"D:P(A;;FA;;;"+c.SignerSID+")(A;;0x12018b;;;"+c.AppSID+")" {
		t.Fatal(s, e)
	}
	for _, bad := range []string{"WD", c.SignerSID, "S-1-5-18", c.AppSID + ")(A;;FA;;;WD"} {
		x := c
		x.AppSID = bad
		if _, e = x.sddl(); e == nil {
			t.Fatal(bad)
		}
	}
	c.Instance = `..\bad`
	if _, e = c.sddl(); e == nil {
		t.Fatal("bad instance")
	}
}
func TestFrameRoundtrip(t *testing.T) {
	var b bytes.Buffer
	p := bytes.Repeat([]byte{0, 1, 2, 255}, maxFrame)
	if e := sendStream(&b, bytes.NewReader(p)); e != nil {
		t.Fatal(e)
	}
	if e := frame(&b, frameEOF, nil); e != nil {
		t.Fatal(e)
	}
	var got []byte
	for {
		k, d, e := readFrame(&b)
		if e != nil {
			t.Fatal(e)
		}
		if k == frameEOF {
			break
		}
		if k != frameData {
			t.Fatal(k)
		}
		got = append(got, d...)
	}
	if !bytes.Equal(p, got) || b.Len() != 0 {
		t.Fatal("stream mismatch")
	}
}
func TestMalformedFrame(t *testing.T) {
	for _, b := range [][]byte{{0, 0, 0, 0, 0}, {1, 255, 255, 255, 255}, {2, 0, 0, 0, 1, 0}, {3, 0, 0, 0, 2, 0, 0}, {1, 0, 0, 0, 0}, {1, 0, 0, 0, 2, 1}, {1, 0}} {
		if _, _, e := readFrame(bytes.NewReader(b)); e == nil {
			t.Fatal("accepted malformed frame", b)
		}
	}
	if _, _, e := readFrame(bytes.NewReader(nil)); e != io.EOF {
		t.Fatal(e)
	}
}
