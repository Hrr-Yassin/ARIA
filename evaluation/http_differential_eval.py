"""Score controlled-identity authorization analysis against ground truth over real HTTP.

Run: python -m evaluation.http_differential_eval --output PATH [--set v1|holdout|holdout2|holdout3|all]

Each scenario is served by a loopback-only application (127.0.0.1, ephemeral port).
Raw HTTP bytes are captured with a real socket for the owner, a second controlled
identity, an anonymous client and two controls, then reviewed by ARIA's own functions.
No external network, database, provider, credential or model is involved.

Arms (all existing ARIA code unless noted):
  b0_equivalence     authorization_review digest equivalence, read with expected=deny
  b1_equivalence_oracle  b0 plus an oracle list of volatile JSON keys to ignore
  b2_exposure_oracle exposure_review with an oracle-named private top-level JSON key;
                     not applicable to HTML, CSV, binary, nested or list bodies
  analysis_pair      differential analysis using only the owner and other captures
  analysis_full      differential analysis plus anonymous, negative and own-object controls

The oracle arms receive information a real operator must supply by reading the
evidence. The analysis arms receive none. Ground truth is author-written.
"""
from __future__ import annotations

import argparse
import base64
import contextlib
import hashlib
import importlib
import json
import platform
import socket
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from fastapi import HTTPException

from memory.application_map import (AuthorizationReview, ExposureReview, authorization_review,
                                    compare_responses, exposure_review)

TOKENS = {'A': 'tokA', 'B': 'tokB'}
SETS = {'v1': ['evaluation.http_differential_scenarios'],
        'holdout': ['evaluation.http_differential_holdout'],
        'holdout2': ['evaluation.http_differential_holdout2'],
        'holdout3': ['evaluation.http_differential_holdout3']}
SETS['all'] = SETS['v1'] + SETS['holdout'] + SETS['holdout2'] + SETS['holdout3']


def load(selected: str):
    scenarios, sources = [], []
    for name in SETS[selected]:
        module = importlib.import_module(name)
        scenarios.extend(module.SCENARIOS)
        sources.append({'module': name, 'sha256': hashlib.sha256(Path(module.__file__).read_bytes()).hexdigest(),
                        'scenarios': len(module.SCENARIOS)})
    ids = [s.id for s in scenarios]
    if len(set(ids)) != len(ids):
        raise ValueError('Duplicate scenario ids')
    return scenarios, sources


@contextlib.contextmanager
def serve(scenarios):
    table = {s.id: s for s in scenarios}

    class Handler(BaseHTTPRequestHandler):
        protocol_version = 'HTTP/1.1'

        def log_message(self, *args):
            pass

        def do_GET(self):
            _, sid, rest = (self.path.split('/', 2) + ['', ''])[:3]
            scenario = table.get(sid)
            if scenario is None:
                self.send_response(404)
                self.send_header('Content-Length', '0')
                self.send_header('Connection', 'close')
                self.end_headers()
                return
            user = {f'Bearer {token}': name for name, token in TOKENS.items()}.get(
                self.headers.get('Authorization', ''))
            status, headers, body = scenario.behave(user, '/' + rest)
            self.send_response(status)
            for key, value in headers:
                self.send_header(key, value)
            self.send_header('Content-Length', str(len(body)))
            self.send_header('Connection', 'close')
            self.end_headers()
            self.wfile.write(body)

    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        yield server.server_address[1]
    finally:
        server.shutdown()
        server.server_close()
        thread.join(5)


def exchange(port: int, path: str, token: str | None) -> tuple[bytes, bytes]:
    request = (f'GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\n'
               + (f'Authorization: Bearer {token}\r\n' if token else '')
               + 'Accept: */*\r\nConnection: close\r\n\r\n').encode()
    with socket.create_connection(('127.0.0.1', port), timeout=5) as sock:
        sock.sendall(request)
        chunks = []
        while True:
            data = sock.recv(65536)
            if not data:
                break
            chunks.append(data)
    return request, b''.join(chunks)


def collect(scenario, port: int) -> dict:
    owner_id, other_id, missing_id = scenario.ids

    def path(oid):
        return f'/{scenario.id}' + scenario.route.format(id=oid)
    plan = {'owner': ('A', owner_id), 'other': ('B', owner_id), 'anonymous': (None, owner_id),
            'negative': ('B', missing_id), 'control': ('B', other_id)}
    captured = {}
    for role, (user, oid) in plan.items():
        request, response = exchange(port, path(oid), TOKENS.get(user))
        captured[role] = {'path': path(oid), 'request': request, 'response': response}
        # Millisecond timestamps in a response must differ between requests, as they do in real traffic.
        time.sleep(0.003)
    return captured


def build_state(port: int, captured: dict) -> dict:
    origin = f'http://127.0.0.1:{port}'

    def capture(role, identity, evidence):
        item = captured[role]
        return {'identity_id': identity, 'evidence_id': evidence, 'method': 'GET', 'origin': origin,
                'route': item['path'], 'expired': False,
                'original': {'url': origin + item['path'],
                             'request_b64': base64.b64encode(item['request']).decode(),
                             'response_b64': base64.b64encode(item['response']).decode()}}
    identity = {'active': True, 'researcher_controlled': True}
    return {'identities': {'a': {**identity, 'credentials': {'authorization': 'Bearer tokA'}},
                           'b': {**identity, 'credentials': {'authorization': 'Bearer tokB'}},
                           'anon': {**identity, 'credentials': {}}},
            'objects': {'o': {'owner_identity_id': 'a', 'evidence_ids': ['e1']}},
            'permissions': {}, 'requests': {}, 'workflows': {},
            'captures': {'c1': capture('owner', 'a', 'e1'), 'c2': capture('other', 'b', 'e2'),
                         'c3': capture('anonymous', 'anon', 'e3'), 'c4': capture('negative', 'b', 'e4'),
                         'c5': capture('control', 'b', 'e5')}}


def supports_analysis() -> bool:
    return 'anonymous_capture_id' in AuthorizationReview.model_fields


def decide(scenario, state: dict, captured: dict) -> dict:
    state['permissions'] = {'p': {'id': 'p', 'object_id': 'o', 'identity_id': 'b', 'operation': 'read',
                                  'expected': scenario.expected}}
    row, errors = {}, {}
    pair = AuthorizationReview(object_id='o', owner_capture_id='c1', other_capture_id='c2', operation='read')

    def attempt(arm, fn):
        try:
            return fn()
        except HTTPException as error:
            errors[arm] = f'{error.status_code}: {error.detail}'
        except Exception as error:  # a crash is a result, not a reason to stop measuring
            errors[arm] = f'{type(error).__name__}: {error}'
        return None

    base = attempt('b0_equivalence', lambda: authorization_review(state, pair))
    row['b0_equivalence'] = bool(base and scenario.expected == 'deny' and base['comparison']['equivalent'])
    owner, other = captured['owner']['response'], captured['other']['response']
    oracle = attempt('b1_equivalence_oracle',
                     lambda: compare_responses(owner, other, list(scenario.oracle_volatile_keys)))
    row['b1_equivalence_oracle'] = bool(oracle and scenario.expected == 'deny' and oracle['equivalent'])
    if scenario.oracle_private_key is None:
        row['b2_exposure_oracle'] = False
        errors['b2_exposure_oracle'] = 'not applicable: no top-level private JSON string'
    else:
        review = attempt('b2_exposure_oracle', lambda: exposure_review(state, ExposureReview(
            capture_id='c2', object_id='o', owner_capture_id='c1', private_json_key=scenario.oracle_private_key,
            inspection_authorized=True, intended_visibility='restricted', observed_audience='outside',
            meaningful_private_content='present', rationale='evaluation harness')))
        row['b2_exposure_oracle'] = bool(review and review['assessment'] == 'candidate_unauthorized_disclosure')
    classes = {}
    if supports_analysis():
        full = AuthorizationReview(object_id='o', owner_capture_id='c1', other_capture_id='c2', operation='read',
                                   anonymous_capture_id='c3', negative_capture_id='c4',
                                   requester_control_capture_id='c5')
        for arm, body in (('analysis_pair', pair), ('analysis_full', full)):
            result = attempt(arm, lambda body=body: authorization_review(state, body))
            analysis = (result or {}).get('analysis') or {}
            classes[arm] = {'classification': analysis.get('classification'),
                            'strength': analysis.get('evidence_strength')}
            row[arm] = analysis.get('classification') == 'violation_candidate'
    return {'decisions': row, 'classes': classes, 'errors': errors}


def metrics(rows, arm: str) -> dict:
    tp = sum(r['truth'] and r['decisions'][arm] for r in rows)
    fp = sum(not r['truth'] and r['decisions'][arm] for r in rows)
    fn = sum(r['truth'] and not r['decisions'][arm] for r in rows)
    tn = sum(not r['truth'] and not r['decisions'][arm] for r in rows)
    precision = tp / (tp + fp) if tp + fp else None
    recall = tp / (tp + fn) if tp + fn else None
    f1 = 2 * precision * recall / (precision + recall) if precision and recall else (0.0 if tp + fp + fn else None)
    return {'tp': tp, 'fp': fp, 'fn': fn, 'tn': tn, 'precision': precision, 'recall': recall, 'f1': f1,
            'accuracy': (tp + tn) / len(rows) if rows else None}


def run(selected: str) -> dict:
    scenarios, sources = load(selected)
    started = time.monotonic()
    rows = []
    with serve(scenarios) as port:
        for scenario in scenarios:
            captured = collect(scenario, port)
            outcome = decide(scenario, build_state(port, captured), captured)
            row = {'id': scenario.id, 'title': scenario.title, 'truth': scenario.violation,
                   'acceptable_classes': sorted(scenario.acceptable), **outcome}
            for arm, info in outcome['classes'].items():
                info['class_ok'] = info['classification'] in scenario.acceptable
            rows.append(row)
    arms = [a for a in ('b0_equivalence', 'b1_equivalence_oracle', 'b2_exposure_oracle', 'analysis_pair',
                        'analysis_full') if all(a in r['decisions'] for r in rows)]
    report = {'scenario_set': selected, 'sources': sources, 'scenarios': len(rows),
              'positives': sum(r['truth'] for r in rows), 'http_requests': 5 * len(rows),
              'python': platform.python_version(), 'wall_seconds': round(time.monotonic() - started, 3),
              'analysis_available': supports_analysis(),
              'arms': {arm: metrics(rows, arm) for arm in arms}, 'rows': rows,
              'limitations': ['Scenarios are author-written, GET-only and single-resource; they describe '
                              'application behavior and do not test discovery.',
                              'Oracle arms receive operator knowledge the analysis arms do not.',
                              'This measures analysis of captured evidence, not model reasoning or autonomy.']}
    for arm in ('analysis_pair', 'analysis_full'):
        if arm in report['arms']:
            ok = [r['classes'][arm]['class_ok'] for r in rows]
            report['arms'][arm]['classification_accuracy'] = sum(ok) / len(ok)
    return report


def table(report: dict) -> str:
    arms = list(report['arms'])
    lines = [f"{'scenario':34} truth " + ' '.join(f'{a[:11]:>11}' for a in arms)]
    for r in report['rows']:
        flags = ' '.join(f"{'FLAG' if r['decisions'][a] else '-':>11}" for a in arms)
        lines.append(f"{r['id']:34} {'VULN' if r['truth'] else 'safe':5} {flags}")
    lines.append('')
    for arm, m in report['arms'].items():
        fmt = lambda v: 'n/a' if v is None else f'{v:.2f}'
        extra = f" class_acc={m['classification_accuracy']:.2f}" if 'classification_accuracy' in m else ''
        lines.append(f"{arm:24} tp={m['tp']} fp={m['fp']} fn={m['fn']} tn={m['tn']} "
                     f"precision={fmt(m['precision'])} recall={fmt(m['recall'])} f1={fmt(m['f1'])}{extra}")
    return '\n'.join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--set', choices=sorted(SETS), default='v1')
    args = parser.parse_args()
    report = run(args.set)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + '\n')
    print(table(report))
    print(f"\nwrote {args.output} ({report['http_requests']} loopback requests, {report['wall_seconds']}s)")


if __name__ == '__main__':
    sys.exit(main())
