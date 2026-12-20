package main

import (
	"encoding/json"
	"fmt"
	"os"
	"testing"
)

func fixture(t *testing.T, n int) ([]byte, []byte) {
	t.Helper()
	p, e := os.ReadFile(fmt.Sprintf("examples/run-%d/trusted-sample-pins.json", n))
	if e != nil {
		t.Fatal(e)
	}
	r, e := os.ReadFile(fmt.Sprintf("examples/run-%d/confirmed-observations.json", n))
	if e != nil {
		t.Fatal(e)
	}
	return p, r
}
func TestArchivedSessions(t *testing.T) {
	for n := 1; n <= 3; n++ {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			p, r := fixture(t, n)
			v, e := review(p, r)
			if e != nil || v.Agreement != 8 || v.VerifiedSignatures != 32 || v.Incomplete != 0 || v.Conflict != 0 || v.Checkpoints[7].Count != 16 {
				t.Fatalf("%+v %v", v, e)
			}
		})
	}
}
func TestSingleObservation(t *testing.T) {
	p, r := fixture(t, 1)
	var rs []receipt
	if e := json.Unmarshal(r, &rs); e != nil {
		t.Fatal(e)
	}
	r, e := json.Marshal(rs[:1])
	if e != nil {
		t.Fatal(e)
	}
	v, e := review(p, r)
	if e != nil || v.Incomplete != 1 || v.VerifiedSignatures != 2 {
		t.Fatalf("%+v %v", v, e)
	}
}
func TestEmptyCollection(t *testing.T) {
	p, _ := fixture(t, 1)
	v, e := review(p, []byte("[]"))
	if e != nil || len(v.Checkpoints) != 0 || v.VerifiedSignatures != 0 {
		t.Fatalf("%+v %v", v, e)
	}
}
func TestMissingPins(t *testing.T) {
	_, r := fixture(t, 1)
	if _, e := review([]byte("[]"), r); e == nil {
		t.Fatal("expected missing pins rejection")
	}
}
