import gzip
import json
import unittest

from memory import http_differential as hd
from memory.http_differential import Capture, analyze

OWNER_URL = 'https://lab.test/api/orders/1001'
MISSING_URL = 'https://lab.test/api/orders/9999'
OWN_URL = 'https://lab.test/api/orders/2002'
ALICE = {'id': 1001, 'customer': 'alice.martin@example.test', 'ship_to': '14 Birch Lane, Springfield',
         'total': '149.90', 'status': 'shipped', 'currency': 'USD'}
BOB = {'id': 2002, 'customer': 'bob.keller@example.test', 'ship_to': '9 Quarry Road, Shelbyville',
       'total': '23.50', 'status': 'processing', 'currency': 'USD'}


def raw(body, status=200, ctype='application/json', headers=(), encoded=None):
    if isinstance(body, (dict, list)):
        body = json.dumps(body)
    if isinstance(body, str):
        body = body.encode()
    payload = body if encoded is None else encoded
    lines = [f'HTTP/1.1 {status} X', f'Content-Type: {ctype}', f'Content-Length: {len(payload)}',
             *[f'{key}: {value}' for key, value in headers]]
    return ('\r\n'.join(lines) + '\r\n\r\n').encode() + payload


def noisy(row, request_id):
    return {**row, 'request_id': request_id, 'served_at': '2026-11-23T10:00:0%dZ' % (len(request_id) % 10)}


OWNER = Capture(raw(noisy(ALICE, 'req-owner-1')), OWNER_URL)
NEGATIVE = Capture(raw({'error': 'not found'}, 404), MISSING_URL)
CONTROL = Capture(raw(noisy(BOB, 'req-bob-2')), OWN_URL)
ANONYMOUS = Capture(raw({'error': 'authentication required'}, 401), OWNER_URL)


def other(body, status=200, **kwargs):
    return Capture(raw(body, status, **kwargs), OWNER_URL)


class OwnerSpecificContent(unittest.TestCase):
    def test_leak_with_controls_is_strong_and_value_free(self):
        result = analyze('deny', OWNER, other(noisy(ALICE, 'req-other-3-different')), ANONYMOUS, NEGATIVE, CONTROL)
        self.assertEqual((result['classification'], result['evidence_strength'], result['candidate']),
                         ('violation_candidate', 'strong', True))
        self.assertIn('$.customer', {item['locator'] for item in result['leaked']})
        self.assertIn('$.request_id', result['volatile_ignored'])
        self.assertEqual(result['needs'], [])
        text = json.dumps(result)
        for secret in ('alice.martin', 'Birch Lane', '149.90'):
            self.assertNotIn(secret, text)

    def test_without_controls_a_leak_is_only_weak_and_asks_for_them(self):
        result = analyze('deny', OWNER, other(noisy(ALICE, 'req-other-3')))
        self.assertEqual((result['classification'], result['evidence_strength']), ('violation_candidate', 'weak'))
        self.assertEqual(len(result['needs']), 3)

    def test_shared_boilerplate_is_subtracted_only_when_controls_show_it(self):
        shared = {'support': 'support@acme.test', 'phone': '+44 20 7946 0958'}
        owner = Capture(raw({**noisy(ALICE, 'a'), **shared}), OWNER_URL)
        denied = other({'status': 'unavailable', **shared})
        self.assertTrue(analyze('deny', owner, denied)['candidate'])
        control = Capture(raw({**noisy(BOB, 'b'), **shared}), OWN_URL)
        result = analyze('deny', owner, denied, control=control)
        self.assertFalse(result['candidate'])
        self.assertNotEqual(result['classification'], 'violation_candidate')

    def test_values_reflected_from_the_request_are_not_leaks(self):
        reflected = other({'message': 'Order 1001 is not available for this account', 'order_id': 1001,
                           'id': '1001'})
        result = analyze('deny', OWNER, reflected)
        self.assertFalse(result['candidate'])
        self.assertEqual(result['classification'], 'enforced')

    def test_requester_own_data_wins_over_the_negative_control_rule(self):
        session_bound = other(noisy(BOB, 'req-x'))
        same_for_everything = Capture(raw(noisy(BOB, 'req-n')), MISSING_URL)
        result = analyze('deny', OWNER, session_bound, negative=same_for_everything, control=CONTROL)
        self.assertEqual(result['classification'], 'requester_own_data')

    def test_public_content_is_not_an_authorization_candidate(self):
        public = Capture(raw(noisy(ALICE, 'req-anon')), OWNER_URL)
        result = analyze('deny', OWNER, other(noisy(ALICE, 'req-other')), anonymous=public, negative=NEGATIVE,
                         control=CONTROL)
        self.assertEqual(result['classification'], 'publicly_accessible')
        self.assertFalse(result['candidate'])

    def test_expected_allow_never_produces_a_candidate(self):
        leak = analyze('allow', OWNER, other(noisy(ALICE, 'req-other')))
        self.assertEqual((leak['classification'], leak['candidate']), ('consistent_with_expectation', False))
        refused = analyze('allow', OWNER, other({'error': 'forbidden'}, 403))
        self.assertEqual(refused['classification'], 'unexpected_denial')


class Refusals(unittest.TestCase):
    def test_status_and_body_based_refusals(self):
        cases = [
            ('forbidden', other({'error': 'forbidden'}, 403), 'enforced'),
            ('unauthorized', other({'error': 'x'}, 401), 'enforced'),
            ('redirect to login', Capture(raw(b'', 302, 'text/html', [('Location', '/login?next=/x')]), OWNER_URL),
             'enforced'),
            ('sso redirect', Capture(raw(b'', 302, 'text/html', [('Location', 'https://sso.acme.test/a')]),
                                     OWNER_URL), 'enforced'),
            ('soft denial', other({'error': 'Access denied', 'code': 'E_PERM'}), 'enforced'),
            ('graphql forbidden', other({'data': {'order': None}, 'errors': [{'message': 'Forbidden'}]}), 'enforced'),
            ('login page', other('<html><body><form><input type="password"></form></body></html>',
                                 ctype='text/html'), 'enforced'),
            ('not found', other({'error': 'order not found'}, 404), 'not_found_concealment'),
            ('success false', other({'success': False, 'message': 'Order not found', 'data': []}),
             'not_found_concealment'),
            ('null data', other({'status': 'ok', 'data': None}), 'no_owner_content'),
            ('empty body', other(b''), 'no_owner_content'),
            ('empty array', other([]), 'no_owner_content'),
            ('rate limited', other({'error': 'slow down'}, 429), 'inconclusive'),
            ('server error', other({'error': 'boom'}, 500), 'inconclusive'),
            ('other redirect', Capture(raw(b'', 301, 'text/html', [('Location', '/en/x')]), OWNER_URL),
             'inconclusive'),
        ]
        for name, capture, expected in cases:
            with self.subTest(name):
                result = analyze('deny', OWNER, capture)
                self.assertEqual(result['classification'], expected)
                self.assertFalse(result['candidate'])

    def test_a_denial_message_does_not_hide_two_independent_identifiers(self):
        one = other('<p>Access denied. Contact support@acme.test</p>', ctype='text/html')
        owner = Capture(raw('<p>Invoice 1001</p><p>support@acme.test</p><p>alice.martin@example.test</p>',
                            ctype='text/html'), OWNER_URL)
        self.assertFalse(analyze('deny', owner, one)['candidate'])
        two = other('<p>Access denied. Contact support@acme.test or alice.martin@example.test</p>',
                    ctype='text/html')
        self.assertTrue(analyze('deny', owner, two)['candidate'])

    def test_explicit_error_status_with_owner_data_is_still_a_candidate(self):
        body = {'error': 'forbidden', 'detail': 'order belongs to alice.martin@example.test'}
        self.assertTrue(analyze('deny', OWNER, other(body, status=403))['candidate'])


class ResponseFormats(unittest.TestCase):
    def leak(self, capture):
        return analyze('deny', OWNER, capture)

    def test_gzip_and_chunked_bodies_are_decoded(self):
        body = json.dumps(noisy(ALICE, 'zip')).encode()
        zipped = other(body, encoded=gzip.compress(body), headers=[('Content-Encoding', 'gzip')])
        self.assertTrue(self.leak(zipped)['candidate'])
        chunked = raw(b'', headers=[('Transfer-Encoding', 'chunked')]).replace(b'Content-Length: 0\r\n', b'')
        chunked += b'%x\r\n' % len(body) + body + b'\r\n0\r\n\r\n'
        self.assertTrue(self.leak(Capture(chunked, OWNER_URL))['candidate'])

    def test_declared_latin1_charset_is_honoured(self):
        page = '<html><body><p>Jörg Müller (joerg.mueller@example.test)</p></body></html>'
        owner = Capture(raw(page, ctype='text/html; charset=iso-8859-1', encoded=page.encode('latin-1')), OWNER_URL)
        result = analyze('deny', owner, Capture(raw(page, ctype='text/html; charset=iso-8859-1',
                                                    encoded=page.encode('latin-1')), OWNER_URL))
        self.assertTrue(result['candidate'])

    def test_embedded_script_json_is_evidence_but_other_scripts_are_not(self):
        state = json.dumps({'customer': ALICE['customer'], 'ship_to': ALICE['ship_to']})
        page = ('<html><body><div id="app">Loading</div><script type="application/json" id="d">%s</script>'
                '<span class="nonce">%s</span></body></html>')
        owner = Capture(raw(page % (state, 'n1'), ctype='text/html'), OWNER_URL)
        self.assertTrue(analyze('deny', owner, Capture(raw(page % (state, 'n2'), ctype='text/html'),
                                                       OWNER_URL))['candidate'])
        assigned = ('<html><body><script>window.__INITIAL_STATE__ = %s;</script><i>%s</i></body></html>')
        owner = Capture(raw(assigned % (state, 'n1'), ctype='text/html'), OWNER_URL)
        self.assertTrue(analyze('deny', owner, Capture(raw(assigned % (state, 'n2'), ctype='text/html'),
                                                       OWNER_URL))['candidate'])
        plain = '<html><body><script>var email = "alice.martin@example.test";</script><i>%s</i></body></html>'
        owner = Capture(raw(plain % 'n1', ctype='text/html'), OWNER_URL)
        self.assertFalse(analyze('deny', owner, Capture(raw(plain % 'n2', ctype='text/html'),
                                                        OWNER_URL))['candidate'])

    def test_custom_header_values_are_evidence_but_per_request_headers_are_not(self):
        headers = [('X-Order-Owner', ALICE['customer']), ('X-Request-Id', 'abc')]
        owner = Capture(raw({'status': 'ok'}, headers=headers), OWNER_URL)
        leaked = Capture(raw({'status': 'ok'}, headers=[('X-Order-Owner', ALICE['customer']),
                                                        ('X-Request-Id', 'xyz')]), OWNER_URL)
        result = analyze('deny', owner, leaked)
        self.assertTrue(result['candidate'])
        self.assertIn('header:x-order-owner', {item['locator'] for item in result['leaked']})
        self.assertNotIn('header:x-request-id', {item['locator'] for item in result['leaked']})

    def test_percent_encoded_and_reformatted_values_still_match(self):
        owner = Capture(raw({'contact': 'alice.martin%40example.test', 'phone': '+1 (555) 010-4477'}), OWNER_URL)
        other_ = Capture(raw({'contact': 'alice.martin%40example.test', 'phone': '15550104477'}), OWNER_URL)
        result = analyze('deny', owner, other_)
        self.assertTrue(result['candidate'])
        self.assertEqual({'$.contact', '$.phone'}, {item['locator'] for item in result['leaked']})

    def test_identical_bodies_are_a_leak_only_when_nothing_explains_them(self):
        page = 'your parcel left the depot this morning and the driver will call you on arrival please wait'
        same = Capture(raw(page, ctype='text/plain'), OWNER_URL)
        self.assertTrue(analyze('deny', same, same)['candidate'])
        shell = analyze('deny', same, same, control=Capture(raw(page, ctype='text/plain'), OWN_URL))
        self.assertFalse(shell['candidate'])

    def test_long_exact_prose_is_specific_but_short_prose_is_not(self):
        twelve = 'customer asked for delivery after six in the evening and to leave'
        eleven = ' '.join(twelve.split()[:-1])
        self.assertEqual((len(twelve.split()), len(eleven.split())), (12, 11))
        for words, expected in ((twelve, True), (eleven, False)):
            with self.subTest(words=len(words.split())):
                owner = Capture(raw(noisy({'note': words}, 'a')), OWNER_URL)
                result = analyze('deny', owner, Capture(raw(noisy({'note': words}, 'b')), OWNER_URL))
                self.assertEqual(result['candidate'], expected)


class MechanismEvidence(unittest.TestCase):
    """Each test fails if the named mechanism is removed; found by mutation, not by inspection."""

    def test_ids_and_slugs_reflected_from_the_url_are_not_leaks(self):
        url = 'https://lab.test/api/orders/4400123'
        owner = Capture(raw({'order_number': 4400123, 'customer': 'alice.martin@example.test'}), url)
        echoed = Capture(raw({'message': 'Order 4400123 is not available', 'order_number': 4400123,
                              'ref': '4400123'}), url)
        self.assertFalse(analyze('deny', owner, echoed)['candidate'])
        slug = 'https://lab.test/users/alice.martin@example.test/orders'
        owner = Capture(raw({'user': 'alice.martin@example.test', 'balance': 5231.17}), slug)
        echoed = Capture(raw({'detail': 'no orders for alice.martin@example.test'}), slug)
        self.assertFalse(analyze('deny', owner, echoed)['candidate'])

    def test_a_negative_control_alone_subtracts_shared_content(self):
        shared = {'support': 'support@acme.test', 'phone': '+44 20 7946 0958'}
        owner = Capture(raw({**noisy(ALICE, 'a'), **shared}), OWNER_URL)
        denied = other({'status': 'unavailable', **shared})
        self.assertTrue(analyze('deny', owner, denied)['candidate'])
        missing = Capture(raw({'error': 'not found', **shared}, 404), MISSING_URL)
        self.assertFalse(analyze('deny', owner, denied, negative=missing)['candidate'])

    def test_percent_encoding_is_decoded_in_text_bodies(self):
        page = '<html><body><p>alice.martin%%40example.test</p><i>%s</i></body></html>'
        owner = Capture(raw(page % 'n1', ctype='text/html'), OWNER_URL)
        leaked = Capture(raw(page % 'n2', ctype='text/html'), OWNER_URL)
        self.assertTrue(analyze('deny', owner, leaked)['candidate'])

    def test_prefilled_form_fields_and_mailto_links_carry_owner_data(self):
        form = ('<html><body><form><input name="email" value="alice.martin@example.test">'
                '<input name="ship_to" value="14 Birch Lane, Springfield"></form><i>%s</i></body></html>')
        owner = Capture(raw(form % 'n1', ctype='text/html'), OWNER_URL)
        self.assertTrue(analyze('deny', owner, Capture(raw(form % 'n2', ctype='text/html'),
                                                       OWNER_URL))['candidate'])
        link = '<html><body><a href="mailto:alice.martin%%40example.test">Contact</a><i>%s</i></body></html>'
        owner = Capture(raw(link % 'n1', ctype='text/html'), OWNER_URL)
        self.assertTrue(analyze('deny', owner, Capture(raw(link % 'n2', ctype='text/html'),
                                                       OWNER_URL))['candidate'])
        plain = '<html><body><a href="/orders/1001/edit">Edit</a><i>%s</i></body></html>'
        owner = Capture(raw(plain % 'n1', ctype='text/html'), OWNER_URL)
        self.assertFalse(analyze('deny', owner, Capture(raw(plain % 'n2', ctype='text/html'),
                                                        OWNER_URL))['candidate'])

    def test_declared_charset_decodes_what_utf8_cannot(self):
        text = '<html><body><p>alice.martin@example.test</p><i>%s</i></body></html>'
        make = lambda tag: Capture(raw(b'', ctype='text/html; charset=utf-16',
                                       encoded=(text % tag).encode('utf-16')), OWNER_URL)
        self.assertTrue(analyze('deny', make('n1'), make('n2'))['candidate'])

    def test_undeclared_latin1_text_is_not_treated_as_binary(self):
        text = '<html><body><p>J\u00f6rg joerg.mueller@example.test</p><i>%s</i></body></html>'
        make = lambda tag: Capture(raw(b'', ctype='text/html', encoded=(text % tag).encode('latin-1')), OWNER_URL)
        self.assertTrue(analyze('deny', make('n1'), make('n2'))['candidate'])

    def test_chunked_bodies_are_reassembled_before_parsing(self):
        def chunked(obj):
            body = json.dumps(obj).encode()
            head = b'HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\n\r\n'
            half = len(body) // 2
            return head + b'%x\r\n' % half + body[:half] + b'\r\n%x\r\n' % (len(body) - half) + body[half:] \
                + b'\r\n0\r\n\r\n'
        result = analyze('deny', Capture(chunked(noisy(ALICE, 'a')), OWNER_URL),
                         Capture(chunked(noisy(ALICE, 'b')), OWNER_URL))
        self.assertIn('$.customer', {item['locator'] for item in result['leaked']})

    def test_addresses_and_provider_credentials_are_recognised_by_kind(self):
        page = 'ship to 14 Birch Lane, Springfield total 149.90 reference %s'
        kinds = {item['kind'] for item in analyze('deny', Capture(raw(page % 'a', ctype='text/plain'), OWNER_URL),
                                                   Capture(raw(page % 'b', ctype='text/plain'),
                                                           OWNER_URL))['leaked']}
        self.assertIn('address', kinds)
        key = 'aws_access_key_id: AKIAIOSFODNN7EXAMPLE\nregion: eu-west-1\nrequested: %s\n'
        result = analyze('deny', Capture(raw(key % 'a', ctype='text/yaml'), OWNER_URL),
                         Capture(raw(key % 'b', ctype='text/yaml'), OWNER_URL))
        self.assertTrue(result['candidate'])
        self.assertIn('credential', {item['kind'] for item in result['leaked']})

    def test_sensitive_field_names_raise_otherwise_generic_values(self):
        def row(tag):
            return Capture(raw({'card_last4': '4242', 'balance': 100.5, 'request_id': tag}), OWNER_URL)
        result = analyze('deny', row('a'), row('b'))
        self.assertTrue(result['candidate'])
        self.assertEqual({'financial'}, set(result['exposed_data_classes']))


class HeadRequests(unittest.TestCase):
    def test_head_is_status_only_and_never_a_candidate(self):
        head = lambda status: Capture(raw(b'', status), OWNER_URL)
        ok = analyze('deny', head(200), head(200), method='HEAD')
        self.assertEqual((ok['classification'], ok['candidate']), ('inconclusive', False))
        self.assertTrue(any(need.startswith('get_capture') for need in ok['needs']))
        self.assertEqual(analyze('deny', head(200), head(403), method='HEAD')['classification'], 'enforced')
        self.assertEqual(analyze('deny', head(200), head(404), method='HEAD')['classification'],
                         'not_found_concealment')


class SafetyAndBounds(unittest.TestCase):
    def test_json_keys_that_are_data_never_reach_locators(self):
        keyed = lambda noise: Capture(raw({'alice.martin@example.test': {'balance': 5231.17, 'account_no': 40012345},
                                           'request_id': noise}), OWNER_URL)
        result = analyze('deny', keyed('one'), keyed('two'))
        self.assertTrue(result['candidate'])
        self.assertNotIn('alice', json.dumps(result))
        self.assertTrue(all(item['locator'].startswith('$.*') for item in result['leaked']))

    def test_analysis_is_deterministic(self):
        args = ('deny', OWNER, other(noisy(ALICE, 'req-other')), ANONYMOUS, NEGATIVE, CONTROL)
        self.assertEqual(analyze(*args), analyze(*args))

    def test_invalid_input_is_rejected_not_guessed(self):
        with self.assertRaises(ValueError):
            analyze('maybe', OWNER, OWNER)
        with self.assertRaises(ValueError):
            analyze('deny', OWNER, Capture(b'not http', OWNER_URL))
        with self.assertRaises(ValueError):
            analyze('deny', OWNER, Capture(raw(b'x' * (hd.MAX_BODY + 10), ctype='application/octet-stream'),
                                           OWNER_URL))
        bomb = gzip.compress(b'0' * (hd.MAX_BODY + 100))
        with self.assertRaises(ValueError):
            analyze('deny', OWNER, Capture(raw(b'', headers=[('Content-Encoding', 'gzip')], encoded=bomb), OWNER_URL))

    def test_large_documents_are_bounded(self):
        many = {f'k{i}': f'value-{i}@example.test' for i in range(5000)}
        big = Capture(raw(many), OWNER_URL)
        result = analyze('deny', big, big)
        self.assertLessEqual(len(result['leaked']), hd.MAX_REPORTED)
        deep = Capture(raw('[' * 5000 + ']' * 5000), OWNER_URL)
        self.assertIn(analyze('deny', deep, deep)['classification'], {'inconclusive', 'no_owner_content',
                                                                      'violation_candidate'})


if __name__ == '__main__':
    unittest.main()
