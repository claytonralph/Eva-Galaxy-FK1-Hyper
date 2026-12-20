#!/usr/bin/env bash
# Mutation check: baseline mutants M1-M11, M12-M23 (Eva-Galaxy v0.1), M24-M33 (v0.2).
# Usage of run: run NAME FILE OLD NEW [OLD NEW ...]  (every occurrence of each OLD is replaced)
set -u
root="$(cd "$(dirname "$0")/.." && pwd)"
run() {
  local name="$1" file="$2" tmp; shift 2
  tmp="$(mktemp -d)"; cp -r "$root"/. "$tmp"
  python3 -I -c '
import sys
p=sys.argv[1]+"/"+sys.argv[2]; s=open(p).read(); a=sys.argv[3:]
for o,n in zip(a[0::2],a[1::2]):
    assert o in s,"pattern missing"; s=s.replace(o,n)
open(p,"w").write(s)' "$tmp" "$file" "$@" || { echo "$name: PATTERN MISSING"; rm -rf "$tmp"; return; }
  out="$(cd "$tmp" && go test -count=1 ./fk1/ 2>&1)"
  if echo "$out" | grep -q "build failed"; then echo "$name: BUILD FAILED (invalid mutant)";
  elif echo "$out" | grep -q '^ok'; then echo "$name: SURVIVED";
  else echo "$name: KILLED by $(echo "$out" | grep -E '^--- FAIL' | sed 's/--- FAIL: //;s/ (.*//' | tr '\n' ' ')"; fi
  rm -rf "$tmp"
}
F=fk1/fk1.go
run "M1 lock ignores epoch transcript"   $F 'prevT[:], c2s[:], s2c[:]))' 'prevT[:], c2s[:0], s2c[:0]))'
run "M2 turn signatures not verified"    $F 's.peer != nil && !s.peer.Verify' 'false && s.peer.Verify'
run "M3 KEM secrets not in key schedule" $F 'cat(cat(kems...), ssX, ctx[:])' 'cat(ctx[:])'
run "M4 chain not advanced one-way"      $F 'return out[:32:32], out[32:44:44], out[44:]' 'return out[:32:32], out[32:44:44], append([]byte(nil), ck...)'
run "M5 sending before peer lock"        $F 'if s.turn != nil && s.turn.awaitingPeerLock && s.sendEpoch == s.turn.epoch+1 {' 'if false {'
run "M6 lock tags not checked"           $F 'if !hmac.Equal(body, lockTag(s.kdf, t.kLock, s.peerRole(), T)) {' 'if false {'
run "M7 old root key not used as salt"   $F 'hkdf.Extract(s.kdf, ikm, s.rk)' 'hkdf.Extract(s.kdf, ikm, nil)'
run "M8 signature not bound to epoch"    $F 's.sid, u64(e), s.prevT[:], ekKEM, xPub)' 's.sid, ekKEM, xPub)'
run "M9 X25519 half dropped" $F 'cat(cat(kems...), ssX, ctx[:])' 'cat(cat(kems...), ctx[:])'
run "M10 exposure bound not enforced on receive" $F 'if typ == TypeData && s.maxUnconf > 0 && seq >= s.maxUnconf {' 'if false {'
run "M11 epochs over-confirmed"          $F 's.confirmed = t.epoch + 1' 's.confirmed = t.epoch + 2'
run "M12 responder lock withheld on mismatch (one-sided)" $F 'return replies, ErrLockMismatch' 'return nil, ErrLockMismatch'
run "M13 lock timeout not enforced"      $F 'if t := s.turn; t != nil && s.lockTimeout > 0 && now.Sub(s.pendingSince) > s.lockTimeout {' 'if false {'
run "M14 epoch age not enforced"         $F 'if s.maxAge > 0 && now.Sub(s.epochStart) > s.maxAge {' 'if false {'
run "M15 composite accepts either component" fk1/composite.go 'return okA && okB' 'return okA || okB'
run "M16 epoch clock not reset on confirmation" $F '	s.turn = nil
	s.epochStart = s.clock()' '	s.turn = nil'
run "M17 delivery mislabelled with later epoch" $F 's.lastEpoch = epoch' 's.lastEpoch = epoch + 1'
run "M18 tamper abort misclassified"     $F 'return AbortTamperDetected' 'return AbortProtocolViolation'
run "M19 KDF suite selection ignored"    $F 's.kdf = sha256.New' 's.kdf = newSHA3'
run "M20 v2 schedule: KEM secrets dropped from ikm" $F 'ikm = cat(cat(kems...), ssX)' 'ikm = cat(ssX[:0])'
run "M21 v2 schedule: ctx dropped from Expand labels" $F '	info := string(ctx[:])' '	info := ""'
run "M22 v2 schedule: X25519 half dropped" $F 'ikm = cat(cat(kems...), ssX)' 'ikm = cat(cat(kems...))'
run "M23 LC-6 not enforced" $F 'cfg.TurnInterval+cfg.LockTimeout >= cfg.MaxUnconfirmedAge {' 'false {'
# ---- Eva-Galaxy v0.2 ----
run "M24 nested: KEM secrets skipped" $F 'for _, ss := range kems {' 'for _, ss := range kems[:0] {'
run "M25 nested: X25519 step skipped" $F 'next := must(hkdf.Extract(s.kdf, ssX, prk))' 'next := append([]byte(nil), prk...)'
run "M26 nested: old root key not chained in" $F 'prk = append([]byte(nil), s.rk...)' 'prk = make([]byte, 32)'
run "M27 dual: initiator encapsulation dropped (both sides)" $F 'kems, pubs = append(kems, ssI), append(pubs, ekR, ctI)' 'pubs = append(pubs, ekR, ctI)' '[][]byte{t.ssR, ssI}' '[][]byte{t.ssR}'
run "M28 length checks before verify removed" $F 'if len(ekKEM) != mlkem.EncapsulationKeySize768 || len(xPubI) != x25519Len {' 'if false {'
run "M29 signed turn message not length-prefixed" $F 'return pack([]byte("FK1 turn")' 'return cat([]byte("FK1 turn")'
run "M30 peer turn-rate limit ignored" $F 'if !s.allowPeerTurn() {' 'if false {'
run "M31 dual responder sends before TURN-FIN" $F '	if s.turn != nil && s.turn.waitFin {' '	if false {'
run "M32 TURN-FIN signature not verified" $F 's.peer != nil && !s.peer.Verify(s.finSigMsg' 'false && !s.peer.Verify(s.finSigMsg'
run "M33 ctx not bound to dual-KEM public values" $F 'append([][]byte{[]byte("FK1 ctx"), s.sid, u64(e), s.prevT[:]}, pubs...)' '[][]byte{[]byte("FK1 ctx"), s.sid, u64(e), s.prevT[:]}'
