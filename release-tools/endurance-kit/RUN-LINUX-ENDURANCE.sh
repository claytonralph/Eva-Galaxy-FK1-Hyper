#!/usr/bin/env bash
# Runs only the established Linux raw FK-1 and protected-channel endurance tests.
# Use disposable test data; not a production security qualification.
set -euo pipefail
[[ $# == 1 && ( $1 == smoke || $1 == full ) ]] || { echo 'Usage: bash RUN-LINUX-ENDURANCE.sh smoke|full' >&2; exit 2; }
mode=$1; root=$(cd -P -- "$(dirname -- "$0")" && pwd)
cd "$root"
for c in sha256sum unzip tar python3 realpath; do command -v "$c" >/dev/null || { echo "BLOCKED: missing $c" >&2; exit 2; }; done
[[ $(uname -s) == Linux && $(uname -m) == x86_64 ]] || { echo 'BLOCKED: native Linux x86-64 required'; exit 2; }
sha256sum -c SHA256SUMS.txt
w=$(mktemp -d); trap 'rm -rf -- "$w"' EXIT
mkdir -p "$root/results"; out=$(mktemp -d "$root/results/HV-ENDURANCE-$(date -u +%Y%m%dT%H%M%SZ)-XXXXXX")
mkdir "$w/source" "$w/app"
unzip -q source.zip -d "$w/source"; unzip -q linux-desktop.zip -d "$w/app"
printf '%s  %s\n' '65efbc80fdc1fa2cd2631cad5b481777a68e8725f34e89f50fc6ac714e379b40' go1.27.3.linux-amd64.tar.gz | sha256sum -c -
tar -xzf go1.27.3.linux-amd64.tar.gz -C "$w"
export PATH="$w/go/bin:$PATH" GOROOT="$w/go" GOTOOLCHAIN=local GOPROXY=off GOWORK=off GOFLAGS=-mod=mod PYTHONDONTWRITEBYTECODE=1
[[ $(go version) == 'go version go1.27.3 linux/amd64' ]] || { echo 'BLOCKED: incorrect compiler'; exit 2; }
(cd "$w/source" && python3 -B verify_package.py) | tee "$out/source-integrity.log"
(cd "$w/app" && python3 -B verify_package.py) | tee "$out/application-integrity.log"
chmod u+x "$w/app/eva-signerd"
sha256sum "$w/app/eva-signerd" > "$out/signer.sha256"
(go version; uname -a; date -u; printf 'scope=Linux native loopback; physical separation not established\n') > "$out/environment.txt"
printf 'gate\tstatus\texit_code\n' > "$out/status.tsv"
failed=0
for gate in smoke network soak resource; do
  if [[ "$mode" == smoke && "$gate" != smoke ]]; then printf '%s\tNOT EXECUTED\t\n' "$gate" >> "$out/status.tsv"; continue; fi
  set +e
  bash "$w/source/sdk/scripts/qualify_endurance.sh" "$w/app/eva-signerd" "$out/$gate-raw" "$gate" 2>&1 | tee "$out/$gate.log"
  codes=("${PIPESTATUS[@]}")
  set -e
  rc=${codes[0]}; if [[ $rc == 0 && ${codes[1]} != 0 ]]; then rc=${codes[1]}; fi
  if [[ $rc == 0 && -f "$out/$gate-raw/RESULT.txt" ]] && grep -q '^EXECUTED PASS:' "$out/$gate-raw/RESULT.txt"; then
    printf '%s\tPASS\t0\n' "$gate" >> "$out/status.tsv"
  else
    printf '%s\tFAIL\t%s\n' "$gate" "$rc" >> "$out/status.tsv"; failed=1
  fi
done
printf 'resource_stability_review\tBLOCKED\t\nseparate_physical_hosts\tBLOCKED\t\nphysical_storage_failure\tBLOCKED\t\nindependent_review\tBLOCKED\t\nproduction_certification\tBLOCKED\t\n' >> "$out/status.tsv"
python3 - "$out" <<'PY'
import hashlib, pathlib, sys, zipfile
r=pathlib.Path(sys.argv[1]); files=sorted(p for p in r.rglob('*') if p.is_file())
def sha(p):
    h=hashlib.sha256()
    with p.open('rb') as f:
        for b in iter(lambda:f.read(1048576),b''):h.update(b)
    return h.hexdigest()
(r/'SHA256SUMS.txt').write_text(''.join(sha(p)+'  '+p.relative_to(r).as_posix()+'\n' for p in files))
zpath=r.with_suffix('.zip')
with zipfile.ZipFile(zpath,'x',zipfile.ZIP_DEFLATED) as z:
    for p in files+[r/'SHA256SUMS.txt']:z.write(p,p.relative_to(r).as_posix())
with zipfile.ZipFile(zpath) as z:
    assert z.testzip() is None
    for p in files:assert hashlib.sha256(z.read(p.relative_to(r).as_posix())).hexdigest()==sha(p)
print('RESULTS ZIP:',zpath)
PY
cat "$out/status.tsv"
if [[ $failed == 1 ]]; then exit 1; fi
# Other mandatory gates remain open. Do not return success for overall release qualification.
exit 2
