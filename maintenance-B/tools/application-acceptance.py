# SPDX-License-Identifier: Apache-2.0
"""Bounded local application exercise using disposable identities and public sample data."""
import argparse
import hashlib
import json
import platform
import pathlib
import queue
import re
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor


def run(exe, profile, protected, count, sessions):
    pq = ['-pq'] if profile != 'classical' else []
    apex = ['-apex'] if profile == 'apex' else []
    with tempfile.TemporaryDirectory(prefix='eva-accept-') as d:
        unlock = {}
        for role in ('client', 'server'):
            unlock[role] = ['-unlock-key', str(pathlib.Path(d) / f'{role}.unlock')] if protected else []
            if protected:
                subprocess.run([exe, 'storage-keygen', '-out', unlock[role][1]], cwd=d, check=True, capture_output=True, timeout=10)
            subprocess.run([exe, 'keygen', '-name', role, *pq, *unlock[role]], cwd=d, check=True, capture_output=True, timeout=10)
            subprocess.run([exe, 'identity-check', '-name', role, *unlock[role]], cwd=d, check=True, capture_output=True, timeout=10)
        p = subprocess.Popen([exe, 'server', '-listen', '127.0.0.1:0', '-sessions', str(sessions), *apex, *unlock['server']], cwd=d, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, encoding='utf-8', bufsize=1)
        q = queue.Queue()

        def reader():
            for line in p.stdout:
                q.put(line)
            q.put(None)

        t = threading.Thread(target=reader, daemon=True)
        t.start()
        try:
            deadline = time.monotonic() + 10
            while True:
                line = q.get(timeout=max(0.01, deadline - time.monotonic()))
                if line is None:
                    raise RuntimeError('server exited before listen')
                m = re.search(r'listening on (127\.0\.0\.1:\d+)', line)
                if m:
                    break
                if time.monotonic() >= deadline:
                    raise RuntimeError('server listen deadline expired')
            expected = {'classical': 'eva-galaxy/0.2', 'composite': 'eva-galaxy/0.2+mldsa65', 'apex': 'eva-galaxy/0.2+mldsa65+apex-lab'}[profile]
            durations = []
            for session in range(sessions):
                started = time.monotonic()
                msgs = [f'public acceptance session {session:02d} sample {i:03d}' for i in range(count)]
                c = subprocess.run([exe, 'client', '-connect', m.group(1), *apex, *unlock['client']], cwd=d, input='\n'.join(msgs)+'\n', capture_output=True, text=True, encoding='utf-8', timeout=30)
                if c.returncode:
                    raise RuntimeError(c.stdout+c.stderr)
                replies = re.findall(r'^< echo: (.*?)   \(epoch \d+, legacy-confirmed\)$', c.stdout, re.M)
                if replies != msgs:
                    raise RuntimeError(f'{profile}: wrong replies for session {session}')
                if f'local outcome: queued={count} replies={count} unresolved_reply_count=0' not in c.stdout:
                    raise RuntimeError('missing local outcome')
                negotiated = re.search(r'negotiated profile=(.*)', c.stdout)
                if not negotiated or negotiated.group(1) != expected:
                    raise RuntimeError('unexpected profile')
                durations.append(round(time.monotonic() - started, 6))
            if p.wait(timeout=15) != 0:
                raise RuntimeError('server exit was not successful')
            t.join(timeout=3)
            if t.is_alive():
                raise RuntimeError('server output did not close')
            remaining = []
            while not q.empty():
                line = q.get_nowait()
                if line is not None:
                    remaining.append(line)
            if f'server outcome: accepted={sessions} sessions_ended={sessions}' not in ''.join(remaining):
                raise RuntimeError('missing server outcome')
            return {'profile': profile, 'negotiated': expected, 'sessions': sessions, 'ordered_replies': count*sessions, 'protected': protected, 'client_exit': 0, 'server_exit': 0, 'session_seconds': durations}
        finally:
            if p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
                    p.wait()
            t.join(timeout=2)
            p.stdout.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('executable')
    parser.add_argument('--protected', action='store_true')
    parser.add_argument('--count', type=int)
    parser.add_argument('--sessions', type=int, default=1)
    parser.add_argument('--expected-sha256')
    parser.add_argument('--report', type=pathlib.Path, help='write a new JSON acceptance report (never overwrite)')
    args = parser.parse_args()
    count = args.count if args.count is not None else (48 if args.protected else 12)
    if not 1 <= count <= 128 or not 1 <= args.sessions <= 8:
        parser.error('count must be 1..128 and sessions 1..8')
    exe = str(pathlib.Path(args.executable).resolve(strict=True))
    with open(exe, 'rb') as f:
        digest = hashlib.file_digest(f, 'sha256').hexdigest()
    if args.expected_sha256 and digest != args.expected_sha256.lower():
        parser.error('executable SHA-256 mismatch')
    if args.report and args.report.exists():
        parser.error('report already exists')
    version = json.loads(subprocess.run([exe, 'version', '-json'], check=True, capture_output=True, text=True, encoding='utf-8', timeout=10).stdout)
    if version.get('protocol') != 'eva-galaxy/0.2' or version.get('confirmation') != 'legacy-mac' or version.get('experimental') is not True or version.get('pq_available') is not True:
        parser.error('expected experimental v0.2 build with PQ support')
    print(f'executable SHA-256={digest}', flush=True)
    with ThreadPoolExecutor(max_workers=3) as pool:
        jobs = [pool.submit(run, exe, profile, args.protected, count, args.sessions) for profile in ('classical', 'composite', 'apex')]
        results = []
        for job in jobs:
            result = job.result()
            results.append(result)
            print(f"PASS {result['profile']}: {result['ordered_replies']} ordered replies; sessions={result['sessions']}; client/server exit=0; protected={result['protected']}", flush=True)
    if args.report:
        report = {'schema': 'eva-local-acceptance-v1', 'executable_sha256': digest, 'build': version, 'host': {'system': platform.system(), 'machine': platform.machine(), 'python': platform.python_version()}, 'messages_per_session': count, 'results': results, 'scope': 'Bounded loopback functional exercise; session times include client startup and shutdown, not isolated rekey latency. No security proof.'}
        with args.report.open('x', encoding='utf-8') as f:
            json.dump(report, f, indent=2)
            f.write('\n')


if __name__ == '__main__':
    main()
