"""Frozen comparison cohort. Labels describe review candidates, never vulnerabilities."""

import json
from pathlib import Path
import unittest

from memory.evidence_conflicts import classify


class EvidenceConflictBenchmark(unittest.TestCase):
    def test_frozen_candidate_cohort(self):
        cases = json.loads(Path(__file__).with_name('fixtures').joinpath('evidence-conflict-cases.json').read_text())
        common = {'scope': 'engagement', 'endpoint_key': 'endpoint', 'method': 'GET',
                  'request_key': 'request', 'observed_at': '2026-01-01T00:00:00+00:00', 'status': 200}
        for case in cases:
            with self.subTest(case=case['id']):
                before = {**common, 'capture_digest': 'original', **case.get('base', {})}
                after = {**common, 'capture_digest': 'new', **case['change']}
                self.assertEqual(classify(before, after), case['expected'])

    def test_frozen_http_normalization_cohort(self):
        import base64
        from datetime import datetime, timedelta, timezone
        from memory.evidence_conflicts import compare, normalize

        cases = json.loads(Path(__file__).with_name('fixtures').joinpath('evidence-conflict-http-cases.json').read_text())
        observed = datetime(2026, 1, 1, tzinfo=timezone.utc)

        def sample(path, header, method, status, seconds, scope, ref, digest):
            request = f'{method} {path} HTTP/1.1\r\nHost: fixture.invalid\r\n'
            request += (header + '\r\n' if header else '') + '\r\n'
            response = f'HTTP/1.1 {status}\r\nContent-Length: 0\r\n\r\n'
            source = {'url': 'http://fixture.invalid' + path,
                      'request_b64': base64.b64encode(request.encode()).decode(),
                      'response_b64': base64.b64encode(response.encode()).decode()}
            return normalize(source, observed + timedelta(seconds=seconds) if seconds is not None else None,
                             scope_digest=scope, evidence_id=ref, capture_digest=digest, secret=b'fixture-key')

        for case in cases:
            with self.subTest(case=case['id']):
                before = sample(case['path'], case.get('header'), 'GET', 200, 0, 'scope', 'before', 'initial')
                after = sample(case.get('other_path', case['path']), case.get('other_header', case.get('header')),
                               case.get('method', 'GET'), case.get('status', 403), case.get('seconds', 1),
                               case.get('scope', 'scope'), 'after', case.get('digest', 'second'))
                result = compare(before, after)
                self.assertEqual(result['outcome'], case['expected'])
                self.assertTrue(result['reason'])
                self.assertEqual(result['evidence_references'], ['before', 'after'] if after else ['before'])
                self.assertNotIn('fixture_session', json.dumps([before, after, result]))
                self.assertNotIn('item=one', json.dumps([before, after, result]))
