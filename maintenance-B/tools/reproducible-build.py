# SPDX-License-Identifier: Apache-2.0
"""Compare ordinary application builds from two independent source directories."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile


def digest(path):
    with path.open('rb') as f:
        return hashlib.file_digest(f, 'sha256').hexdigest()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--go', type=Path, required=True)
    parser.add_argument('--report', type=Path, required=True)
    args = parser.parse_args()
    go = str(args.go.resolve(strict=True))
    if args.report.exists():
        parser.error('report already exists')
    source = Path(__file__).resolve().parent.parent
    env = dict(os.environ, GOTOOLCHAIN='local', GOPROXY='off', GOSUMDB='off',
               GOWORK='off', GOFIPS140='off', CGO_ENABLED='0', GOFLAGS='',
               GOENV='off', GOMAXPROCS='2', GOAMD64='v1')
    version = subprocess.check_output([go, 'version'], env=env, text=True).strip()
    if version.split()[2] != 'go1.27.3':
        parser.error('expected pinned Go 1.27.3')
    results = []
    with tempfile.TemporaryDirectory(prefix='eva-build-a-') as a, tempfile.TemporaryDirectory(prefix='eva-build-b-') as b:
        roots = [Path(a), Path(b)]
        for root in roots:
            for name in ('cmd', 'evagalaxy', 'fk1', 'internal'):
                shutil.copytree(source / name, root / name)
            shutil.copy2(source / 'go.mod', root / 'go.mod')
            if (source / 'go.sum').exists():
                shutil.copy2(source / 'go.sum', root / 'go.sum')
        for target in ('linux', 'windows'):
            for command in ('evagalaxy', 'echo-receipt-review'):
                hashes = []
                for root in roots:
                    output = root / ("build-" + command + ('.exe' if target == 'windows' else ''))
                    subprocess.run([go, 'build', '-trimpath', '-buildvcs=false', '-o', str(output), './cmd/' + command],
                                   cwd=root, env=dict(env, GOOS=target, GOARCH='amd64'), check=True, timeout=180)
                    hashes.append(digest(output))
                match = hashes[0] == hashes[1]
                results.append({'target': target + '/amd64', 'command': command, 'sha256_a': hashes[0], 'sha256_b': hashes[1], 'match': match})
                print(f'{target}/amd64 {command}: {"MATCH" if match else "DIFFERENT"}', flush=True)
    report = {'schema': 'eva-build-comparison-v1', 'go_version': version, 'go_executable_sha256': digest(Path(go)), 'results': results,
              'scope': 'Two source directories, same host and compiler; not independent compiler provenance or native Windows execution.'}
    with args.report.open('x', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
        f.write('\n')
    if not all(r['match'] for r in results):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
