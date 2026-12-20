#!/usr/bin/env python3
"""Check raw endurance evidence; never substitute for independent resource/security review."""
import argparse
import hashlib
import json
import math
from pathlib import Path, PurePosixPath


class EvidenceError(ValueError):
    pass


def require(condition, message):
    if not condition:
        raise EvidenceError(message)


def number(value, name, integer=False):
    require(type(value) in ((int,) if integer else (int, float)), f'{name}: wrong type')
    require(math.isfinite(value) and value >= 0, f'{name}: invalid value')
    return value


def unique_pairs(pairs):
    out = {}
    for key, value in pairs:
        require(key not in out, f'duplicate JSON field: {key}')
        out[key] = value
    return out


def load(path):
    def reject_constant(value):
        raise EvidenceError(f'non-finite JSON constant: {value}')
    return json.loads(path.read_text(encoding='utf-8'), object_pairs_hook=unique_pairs,
                      parse_constant=reject_constant)


def checked_manifest(root):
    root = root.resolve(strict=True)
    rows = {}
    for line in (root / 'SHA256SUMS.txt').read_text(encoding='utf-8').splitlines():
        digest, name = line.split('  ', 1)
        path = PurePosixPath(name)
        require(not path.is_absolute() and '..' not in path.parts, 'unsafe manifest path')
        key = path.as_posix()
        require(key != 'SHA256SUMS.txt' and key not in rows, 'duplicate or recursive manifest')
        require(len(digest) == 64 and all(c in '0123456789abcdef' for c in digest), 'invalid digest')
        p = root / key
        require(p.is_file() and not p.is_symlink() and p.resolve() == p, f'missing or unsafe: {key}')
        with p.open('rb') as f:
            require(hashlib.file_digest(f, 'sha256').hexdigest() == digest, f'hash mismatch: {key}')
        rows[key] = digest
    actual = {p.relative_to(root).as_posix() for p in root.rglob('*') if p.is_file() or p.is_symlink()}
    require(actual == set(rows) | {'SHA256SUMS.txt'}, 'manifest does not cover raw evidence')
    require({'RESULT.txt', 'native.log', 'canonical-before.txt', 'canonical-after.txt', 'compiler.txt', 'signer.sha256'} <= set(rows), 'missing mandatory evidence')
    require((root / 'RESULT.txt').read_text().startswith('EXECUTED PASS:'), 'native runner did not pass')
    require((root / 'compiler.txt').read_text().strip() == 'go version go1.27.3 linux/amd64', 'incorrect compiler')
    require((root / 'canonical-before.txt').read_bytes() == (root / 'canonical-after.txt').read_bytes(), 'canonical verification changed')
    lines = (root / 'canonical-after.txt').read_text().splitlines()
    require(len(lines) == 514 and all(line.endswith(': OK') for line in lines), 'canonical integrity evidence incomplete')
    return rows


def network(d, full):
    target = number(d['target'], 'target', True)
    require((target == 4096 if full else 1 <= target <= 16), 'wrong network scope')
    require(d['full_exhaustion'] is full, 'wrong exhaustion flag')
    ca = number(d['client_authenticated_epochs'], 'client epochs', True)
    sa = number(d['server_authenticated_epochs'], 'server epochs', True)
    require((ca == sa == target if full else target <= ca <= 4096 and target <= sa <= 4096), 'confirmation counts incomplete')
    elapsed = number(d['elapsed_seconds'], 'elapsed')
    require(elapsed > 0, 'zero duration')
    # Existing protocol enforces minimum one-second turn spacing. Allow the
    # initial confirmation and reporting boundary, not accelerated evidence.
    if full:
        require(elapsed >= target - 2, 'full run too short for native turn spacing')
        require(bool(d['client_terminal'] or d['server_terminal']), 'no terminal capacity refusal')
    a = d['audit']
    require(number(a['Files'], 'audit files', True) == 2, 'wrong audit file count')
    signed = number(a['LockSigned'], 'signed LOCKs', True)
    require((signed == 8192 if full else signed >= 2 * target), 'incorrect signed LOCK count')
    for name in ('Malformed', 'LockConflicts'):
        require(number(a[name], name, True) == 0, f'audit {name}')
    for name in ('SequenceAnomalies', 'Equivocations'):
        require(a[name] in (None, []), f'audit {name}')
    if full:
        require(number(a['LockCapacity'], 'capacity refusal', True) >= 1, 'missing capacity refusal')
    return {'scope': 'native TCP loopback', 'target': target, 'client': ca, 'server': sa, 'signed_locks': signed,
            'elapsed_seconds': elapsed, 'full_network_gate': full}


def slope(samples, field):
    xs = [s['Min'] / 60 for s in samples]
    ys = [s[field] for s in samples]
    mx, my = sum(xs) / len(xs), sum(ys) / len(ys)
    den = sum((x - mx) ** 2 for x in xs)
    require(den > 0, 'degenerate sampling interval')
    return sum((x - mx) * (y - my) for x, y in zip(xs, ys)) / den


def soak(d, minimum):
    require(d['durable'] is True and d['protected'] is True, 'not a protected durable soak')
    active = number(d['active_minutes'], 'active minutes')
    total = number(d['minutes'], 'total minutes')
    require(total >= active >= minimum > 0, 'active duration incomplete')
    require(d['order_error'] == '<nil>', 'delivery order error')
    for sent, delivered in [('initiator_sent', 'responder_delivered_in_order'), ('responder_sent', 'initiator_delivered_in_order')]:
        require(number(d[sent], sent, True) == number(d[delivered], delivered, True) > 0, 'delivery incomplete')
    for role in ('initiator', 'responder'):
        for name in ('Violations', 'Unacked', 'UnackedBytes'):
            require(number(d[role][name], role + '.' + name, True) == 0, 'outstanding protocol violation or ACK')
    for role in ('audit_client', 'audit_server'):
        require(number(d[role]['duplicate_pairs'], 'duplicate pairs', True) == 0, 'audit duplication')
        require(number(d[role]['slock_signed'], 'signed LOCKs', True) > 0, 'no signed audit evidence')
    require(number(d['signer_processes_after_close'], 'remaining signers', True) == 0, 'signer process leak')
    tcp = number(d['tcp_faults'], 'TCP faults', True)
    signer = number(d['signer_faults'], 'signer faults', True)
    require(number(d['faults'], 'faults', True) == tcp + signer, 'fault count mismatch')
    logs = d['fault_log'] or []
    require(isinstance(logs, list) and len(logs) == tcp + signer and all(isinstance(x, str) for x in logs), 'fault log incomplete')
    require(sum(' sever ' in x for x in logs) == tcp and sum(' SIGKILL ' in x for x in logs) == signer, 'fault types mismatch')
    if minimum >= 1:
        require(tcp > 0 and signer > 0, 'both fault types required')
    ss = d['samples']
    require(isinstance(ss, list) and len(ss) >= 2, 'resource samples missing')
    previous = -1
    for s in ss:
        n = number(s['Min'], 'sample timestamp')
        require(previous < n <= total, 'invalid sample chronology')
        previous = n
        for field in ('HeapKiB', 'RSSKiB', 'Goroutines', 'FDs', 'Signers', 'Sessions'):
            v = number(s[field], field, True)
            if field in ('HeapKiB', 'RSSKiB', 'Goroutines', 'FDs'):
                require(v > 0, f'missing resource observation: {field}')
    require(ss[-1]['Signers'] == 0, 'post-close sample has signer processes')
    trends = {}
    if minimum >= 60:
        live = ss[:-1]
        require(len(live) >= minimum / 2 and live[0]['Min'] <= 1 and live[-1]['Min'] >= active - 2, 'insufficient live sampling coverage')
        require(all(b['Min'] - a['Min'] <= 2.5 for a, b in zip(live, live[1:])), 'resource sample gap')
        half = live[len(live)//2:]
        for field in ('HeapKiB', 'RSSKiB', 'Goroutines', 'FDs', 'Signers'):
            trends[field] = {'minimum': min(s[field] for s in live), 'maximum': max(s[field] for s in live),
                             'slope_per_hour_second_half': slope(half, field)}
    return {'active_minutes': active, 'initiator_sent': d['initiator_sent'], 'responder_sent': d['responder_sent'],
            'tcp_faults': tcp, 'signer_faults': signer, 'samples': len(ss), 'trends': trends,
            'resource_stability_verdict': 'INDEPENDENT REVIEW REQUIRED'}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('mode', choices=('smoke', 'network', 'soak', 'resource'))
    p.add_argument('directory', type=Path)
    p.add_argument('--expected-signer-sha256', required=True)
    a = p.parse_args()
    try:
        rows = checked_manifest(a.directory)
        sign = (a.directory / 'signer.sha256').read_text().split()[0]
        require(sign == a.expected_signer_sha256, 'signer binary mismatch')
        log = (a.directory / 'native.log').read_text()
        name = 'TestFK1NetworkConfirmationEndurance' if a.mode in ('smoke', 'network') else 'TestFK1Soak'
        require(f'--- PASS: {name} ' in log and f'--- SKIP: {name}' not in log, 'native test did not execute and pass')
        data_name = 'network.json' if a.mode in ('smoke', 'network') else 'soak.json'
        require(data_name in rows, 'missing native JSON')
        d = load(a.directory / data_name)
        result = network(d, a.mode == 'network') if a.mode in ('smoke', 'network') else soak(d, 60 if a.mode == 'soak' else 240)
        print(json.dumps({'status': 'EVIDENCE CHECK PASS', 'mode': a.mode, 'result': result,
                          'release_acceptance': 'NOT ESTABLISHED'}, indent=2, allow_nan=False))
    except (OSError, ValueError, KeyError, TypeError, IndexError, OverflowError) as err:
        p.exit(1, f'REFUSED: {err}\n')


if __name__ == '__main__':
    main()
