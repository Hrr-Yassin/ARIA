"""Held-out adversarial scenarios, written after the analyzer's first measurement.

These aim at weaknesses visible in the analyzer's own design rather than at its
strengths. Predictions recorded before the first run:
  expected misses (analysis arms):  h01 header-only leak, h02 free-text-only leak,
                                    h07 URL-encoded value
  expected pair-mode false positives (no controls to subtract shared content):
                                    h09 div-based chrome, h10 shared support email,
                                    h13 shared build number
Everything else is expected to be handled. No analyzer change is allowed to follow the
first holdout run without being reported as a post-holdout change.
"""
from __future__ import annotations

import gzip
import json
import uuid
from datetime import datetime, timezone

from evaluation.http_differential_scenarios import (IDS, INVOICES, ORDERS, USER_OBJECT, Response, Scenario,
                                                     first_int, html, invoice_main, js, noisy, orders,
                                                     unauthenticated)

ROUTE = '/api/orders/{id}'
VOLATILE = ('request_id', 'served_at')


def rid() -> str:
    return uuid.uuid4().hex


def stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def custom(status: int, content_type: str, body: bytes, headers=()) -> Response:
    return status, [('Content-Type', content_type), *headers], body


def gz(obj: dict) -> Response:
    return 200, [('Content-Type', 'application/json'), ('Content-Encoding', 'gzip')], \
        gzip.compress(json.dumps(obj).encode(), mtime=0)


def div_page(content: str, footer_email: bool = False) -> str:
    contact = ' Contact Support: support@acme.test' if footer_email else ' Contact Support'
    return ('<!doctype html><html><head><title>Acme Store</title></head><body>'
            '<div class="topbar">Acme Store | Home | Orders | Account | Sign out</div>'
            f'<div class="content">{content}</div>'
            f'<div class="footer">Acme Store - 500 Market Street, Springfield -{contact}</div>'
            f'<span class="nonce">{rid()[:16]}</span><!-- rendered {stamp()} --></body></html>')


def div_invoices(*, foreign, footer_email: bool = False):
    def behave(user, path):
        if user is None:
            return 302, [('Location', '/login'), ('Content-Type', 'text/html')], b'<a href="/login">Found</a>'
        oid = first_int(path)
        if oid not in INVOICES:
            return html(div_page('<h1>Not found</h1><p>No such invoice.</p>', footer_email), 404)
        if USER_OBJECT[user] == oid:
            return html(div_page(invoice_main(oid), footer_email))
        return foreign(user, oid)
    return behave


NOTES = {1001: 'customer asked for delivery after six in the evening and to leave the parcel with the neighbour',
         2002: 'customer will collect from the depot on saturday morning and has paid the handling fee already'}


def notes(foreign):
    def behave(user, path):
        if user is None:
            return unauthenticated()
        oid = first_int(path)
        if oid not in NOTES:
            return js({'error': 'not found'}, 404)
        if USER_OBJECT[user] == oid:
            return js(noisy({'note': NOTES[oid]}))
        return foreign(user, oid)
    return behave


PROSE = {1001: 'your parcel left the depot this morning and the driver will call you on arrival please keep the '
               'confirmation code ready',
         2002: 'your parcel is still being packed at the warehouse and will be dispatched once the courier has '
               'collected the pallet'}


def prose(foreign):
    def behave(user, path):
        if user is None:
            return unauthenticated()
        oid = first_int(path)
        if oid not in PROSE:
            return js({'error': 'not found'}, 404)
        if USER_OBJECT[user] == oid:
            return custom(200, 'text/plain; charset=utf-8', PROSE[oid].encode())
        return foreign(user, oid)
    return behave


def xml(oid: int) -> bytes:
    row = ORDERS[oid]
    return (f'<?xml version="1.0"?><order id="{oid}"><customer>{row["customer"]}</customer>'
            f'<ship_to>{row["ship_to"]}</ship_to><total>{row["total"]}</total><generated>{stamp()}</generated>'
            '</order>').encode()


def jsonapi(oid: int) -> dict:
    row = ORDERS[oid]
    customer = str(7731900 + oid)
    return {'data': {'type': 'orders', 'id': str(oid), 'attributes': {'status': row['status'], 'total': row['total']},
                     'relationships': {'customer': {'data': {'type': 'customers', 'id': customer}}}},
            'included': [{'type': 'customers', 'id': customer,
                          'attributes': {'email': row['customer'],
                                         'name': 'Alice Martin' if oid == 1001 else 'Bob Keller'}}],
            'meta': {'request_id': rid(), 'served_at': stamp()}}


def log_lines(oid: int) -> bytes:
    row = ORDERS[oid]
    return (f'{stamp()} login ok user={row["customer"]} ip=203.0.113.{oid % 200}\n'
            f'{stamp()} order viewed id={oid}\n').encode()


def with_build(obj: dict) -> dict:
    return {**obj, 'meta': {'api_build': '4471209', 'request_id': rid()}}


def build_orders(foreign):
    def behave(user, path):
        if user is None:
            return unauthenticated()
        oid = first_int(path)
        if oid not in ORDERS:
            return js(with_build({'error': 'order not found'}), 404)
        if USER_OBJECT[user] == oid:
            return js(with_build(ORDERS[oid]))
        return foreign(user, oid)
    return behave


def header_leak(oid: int) -> Response:
    return 200, [('Content-Type', 'application/json'), ('X-Order-Owner', ORDERS[oid]['customer'])], \
        json.dumps({'status': 'ok', 'request_id': rid()}).encode()


SCENARIOS: list[Scenario] = [
    # ---- violations ----
    Scenario('h01-leak-in-header-only', 'Owner email exposed only in a response header', ROUTE,
             orders(foreign=lambda u, oid: header_leak(oid), owner=lambda u, oid: header_leak(oid)), True,
             frozenset({'violation_candidate'}), oracle_volatile_keys=VOLATILE),
    Scenario('h02-leak-freetext-only', 'Private free-text note with no structured identifiers', '/api/notes/{id}',
             notes(lambda u, oid: js(noisy({'note': NOTES[oid]}))), True, frozenset({'violation_candidate'}),
             oracle_private_key='note', oracle_volatile_keys=VOLATILE),
    Scenario('h03-xml-order', 'XML order document served to other users', ROUTE,
             orders(foreign=lambda u, oid: custom(200, 'application/xml', xml(oid)),
                    owner=lambda u, oid: custom(200, 'application/xml', xml(oid))), True,
             frozenset({'violation_candidate'})),
    Scenario('h04-jsonapi-nested-relationships', 'JSON:API document with included customer resource', ROUTE,
             orders(foreign=lambda u, oid: js(jsonapi(oid)), owner=lambda u, oid: js(jsonapi(oid))), True,
             frozenset({'violation_candidate'}), oracle_volatile_keys=VOLATILE),
    Scenario('h05-text-audit-log', 'Plain-text audit log naming the owner', '/logs/{id}.txt',
             orders(foreign=lambda u, oid: custom(200, 'text/plain', log_lines(oid)),
                    owner=lambda u, oid: custom(200, 'text/plain', log_lines(oid))), True,
             frozenset({'violation_candidate'})),
    Scenario('h06-identical-lowercase-prose', 'Byte-identical prose message with no structured identifiers',
             '/api/messages/{id}', prose(lambda u, oid: custom(200, 'text/plain; charset=utf-8',
                                                               PROSE[oid].encode())), True,
             frozenset({'violation_candidate'})),
    Scenario('h07-leak-urlencoded-value', 'Contact value returned percent-encoded', ROUTE,
             orders(foreign=lambda u, oid: js(noisy({'contact': ORDERS[oid]['customer'].replace('@', '%40')})),
                    owner=lambda u, oid: js(noisy({'contact': ORDERS[oid]['customer'].replace('@', '%40')}))),
             True, frozenset({'violation_candidate'}), oracle_private_key='contact', oracle_volatile_keys=VOLATILE),
    Scenario('h08-div-chrome-owner-leak', 'Invoice page whose chrome is plain divs', '/invoices/{id}',
             div_invoices(foreign=lambda u, oid: html(div_page(invoice_main(oid)))), True,
             frozenset({'violation_candidate'})),
    Scenario('h17-leak-inside-403-body', 'Error body names the owner while returning 403', ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'forbidden',
                                               'detail': f'order belongs to {ORDERS[oid]["customer"]}'}, 403)),
             True, frozenset({'violation_candidate'}), oracle_volatile_keys=VOLATILE),
    Scenario('h20-gzip-json-leak', 'Compressed JSON order served to other users', ROUTE,
             orders(foreign=lambda u, oid: gz(noisy(ORDERS[oid])), owner=lambda u, oid: gz(noisy(ORDERS[oid]))),
             True, frozenset({'violation_candidate'}), oracle_volatile_keys=VOLATILE),

    # ---- safe behavior, including traps aimed at the analyzer ----
    Scenario('h09-div-chrome-denial', 'Denial page sharing div-based chrome with the invoice page', '/invoices/{id}',
             div_invoices(foreign=lambda u, oid: html(div_page(
                 '<h1>Access denied</h1><p>You are not permitted to view this invoice.</p>'))), False,
             frozenset({'enforced'})),
    Scenario('h10-shared-org-footer-email', 'Denial page repeating the shared support email footer',
             '/invoices/{id}', div_invoices(footer_email=True, foreign=lambda u, oid: html(div_page(
                 '<h1>Access denied</h1><p>You are not permitted to view this invoice.</p>', True))), False,
             frozenset({'enforced'})),
    Scenario('h11-graphql-null-order', 'GraphQL-style null with a FORBIDDEN error and HTTP 200', ROUTE,
             orders(foreign=lambda u, oid: js({'data': {'order': None},
                                               'errors': [{'message': 'Forbidden',
                                                           'extensions': {'code': 'FORBIDDEN'}}]}),
                    missing=lambda u, oid: js({'data': {'order': None}, 'errors': [{'message': 'Order not found'}]})),
             False, frozenset({'enforced', 'no_owner_content'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('h12-success-false-envelope', 'success:false envelope with HTTP 200', ROUTE,
             orders(foreign=lambda u, oid: js({'success': False, 'message': 'Order not found', 'data': []}),
                    missing=lambda u, oid: js({'success': False, 'message': 'Order not found', 'data': []})), False,
             frozenset({'not_found_concealment', 'enforced', 'no_owner_content'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('h13-shared-build-number', 'Every response carries the same API build number', ROUTE,
             build_orders(lambda u, oid: js(with_build({'error': 'forbidden'}))), False,
             frozenset({'enforced', 'no_owner_content'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE + ('meta',)),
    Scenario('h14-redirect-to-sso', 'Absolute redirect to a single sign-on host', ROUTE,
             orders(foreign=lambda u, oid: (302, [('Location', 'https://sso.acme.test/authorize?client_id=orders'),
                                                  ('Content-Type', 'text/html')], b'')), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h15-empty-json-array', 'Empty JSON array with HTTP 200', ROUTE,
             orders(foreign=lambda u, oid: js([])), False, frozenset({'no_owner_content'}),
             oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h16-masked-card-shared-last4', 'Masked card and initials that share only the last four digits', ROUTE,
             orders(foreign=lambda u, oid: js(noisy({'id': oid, 'customer': 'A. M.', 'card': '**** 4242',
                                                     'status': ORDERS[oid]['status']}))), False,
             frozenset({'no_owner_content', 'inconclusive'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
]

assert len({s.id for s in SCENARIOS}) == len(SCENARIOS)
assert IDS == (1001, 2002, 9999)
