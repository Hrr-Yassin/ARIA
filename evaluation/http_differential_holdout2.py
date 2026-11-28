"""Second held-out adversarial set, written after the first holdout had been used for tuning.

The first holdout is contaminated: analyzer changes were made against its failures. This
set targets the failure modes of those new mechanisms (header evidence, free-text weight,
percent decoding, soft-denial precedence) and of other real-world response shapes.

Predictions recorded before the first run:
  expected misses (analysis arms, both modes):
    h2-03 short free-text note, h2-05 read-only banner suppressed by the denial rule,
    h2-08 owner data only inside a <script> state blob, h2-09 latin-1 text,
    h2-11 phone number in a different format
  expected pair-mode false positives (shared content, no controls to subtract it):
    h2-01 shared tenant headers, h2-02 shared prose disclaimer
  everything else is expected to be handled.
No analyzer change may follow the first run of this set without being reported as one.
"""
from __future__ import annotations

import base64
import json

from evaluation.http_differential_holdout import ROUTE, VOLATILE, stamp
from evaluation.http_differential_scenarios import (ORDERS, USER_OBJECT, Scenario, first_int, html, invoices, js,
                                                     noisy, orders, page, per_user)

TENANT = [('X-Tenant', 'acme-corp-4471'), ('X-Account-Id', '88421907')]
DISCLAIMER = 'All prices include VAT where applicable and delivery times are estimates that may change without notice'
PROFILES = {1: {'id': 1, 'display_name': 'Alice Martin', 'email': 'alice.martin@example.test',
                'phone': '+1 (555) 010-4477'},
            2: {'id': 2, 'display_name': 'Bob Keller', 'email': 'bob.keller@example.test',
                'phone': '+1 (555) 010-9921'}}
SHORT_NOTES = {1001: 'leave the parcel with the neighbour at number fourteen',
               2002: 'ring twice and wait by the side gate please'}
EMAILS = {'A': 'alice.martin@example.test', 'B': 'bob.keller@example.test'}


def pretty(obj, status=200) -> tuple:
    return status, [('Content-Type', 'application/json')], json.dumps(obj, indent=2, sort_keys=True).encode()


def small(oid: int) -> dict:
    return {**ORDERS[oid], 'links': {'self': f'/api/orders/{oid}'}}


def short_notes(foreign):
    def behave(user, path):
        oid = first_int(path)
        if user is None:
            return js({'error': 'authentication required'}, 401)
        if oid not in SHORT_NOTES:
            return js({'error': 'not found'}, 404)
        if USER_OBJECT[user] == oid:
            return js(noisy({'note': SHORT_NOTES[oid]}))
        return foreign(user, oid)
    return behave


def banner_invoices(user, path):
    oid = first_int(path)
    if user is None:
        return 302, [('Location', '/login'), ('Content-Type', 'text/html')], b'<a href="/login">Found</a>'
    if oid not in (1001, 2002):
        return html(page('Not found', '<h1>Not found</h1><p>No such invoice.</p>'), 404)
    data = {1001: ('Alice Martin', 'alice.martin@example.test', '14 Birch Lane, Springfield'),
            2002: ('Bob Keller', 'bob.keller@example.test', '9 Quarry Road, Shelbyville')}[oid]
    body = f'<h1>Order {oid}</h1><p>Customer: {data[0]}, {data[1]}</p><p>{data[2]}</p>'
    if USER_OBJECT[user] != oid:
        body = '<p class="notice">You do not have permission to edit this order.</p>' + body
    return html(page('Order', body))


def script_state(user, path):
    oid = first_int(path)
    if user is None:
        return 302, [('Location', '/login'), ('Content-Type', 'text/html')], b'<a href="/login">Found</a>'
    if oid not in (1001, 2002):
        return html(page('Not found', '<h1>Not found</h1>'), 404)
    state = json.dumps({'customer': ORDERS[oid]['customer'], 'ship_to': ORDERS[oid]['ship_to']})
    return html('<!doctype html><html><head><title>Your order</title></head><body>'
                f'<script id="state" type="application/json">{state}</script>'
                '<h1>Your order</h1><p>Loading...</p></body></html>')


def latin1_csv(oid: int) -> tuple:
    row = ORDERS[oid]
    text = (f'# generated {stamp()}\norder_id;customer;ship_to\n{oid};{row["customer"].replace("alice", "alicé")};'
            f'{row["ship_to"]}\n')
    return 200, [('Content-Type', 'text/csv; charset=iso-8859-1')], text.encode('latin-1')


def entity_invoice(oid: int) -> str:
    return page('Invoice', f'<h1>Invoice {oid}</h1><p>Bill to: Alice Martin '
                           f'(alice.martin&#64;example.test)</p><p>Total due: $149.90</p>')


def phone_profiles(format_for_foreign):
    def behave(user, path):
        if user is None:
            return js({'error': 'authentication required'}, 401)
        oid = first_int(path)
        if oid not in PROFILES:
            return js({'error': 'not found'}, 404)
        own = {'A': 1, 'B': 2}[user] == oid
        value = PROFILES[oid]['phone'] if own else format_for_foreign(PROFILES[oid]['phone'])
        return js(noisy({'phone': value}))
    return behave


SCENARIOS: list[Scenario] = [
    # ---- violations ----
    Scenario('h2-03-short-note-no-identifiers', 'Short private note with no structured identifiers', '/api/notes/{id}',
             short_notes(lambda u, oid: js(noisy({'note': SHORT_NOTES[oid]}))), True,
             frozenset({'violation_candidate'}), oracle_private_key='note', oracle_volatile_keys=VOLATILE),
    Scenario('h2-04-base64-reference', 'Owner email returned base64-encoded', ROUTE,
             orders(foreign=lambda u, oid: js(noisy({'customer_ref': base64.b64encode(
                 ORDERS[oid]['customer'].encode()).decode()})),
                    owner=lambda u, oid: js(noisy({'customer_ref': base64.b64encode(
                        ORDERS[oid]['customer'].encode()).decode()}))), True,
             frozenset({'violation_candidate'}), oracle_private_key='customer_ref', oracle_volatile_keys=VOLATILE),
    Scenario('h2-05-readonly-banner-with-data', 'Read-only banner above the owner\'s data', '/orders/{id}',
             banner_invoices, True, frozenset({'violation_candidate'})),
    Scenario('h2-06-mixed-list', 'List containing the requester\'s order and the owner\'s', ROUTE,
             orders(foreign=lambda u, oid: js([noisy(ORDERS[USER_OBJECT[u]]), noisy(ORDERS[oid])]),
                    owner=lambda u, oid: js([noisy(ORDERS[oid])])), True, frozenset({'violation_candidate'}),
             oracle_volatile_keys=VOLATILE),
    Scenario('h2-07-entity-encoded-email', 'Owner email written as an HTML entity', '/invoices/{id}',
             invoices(foreign=lambda u, oid: html(entity_invoice(oid))), True, frozenset({'violation_candidate'})),
    Scenario('h2-08-script-state-blob', 'Owner data only inside an embedded JSON state script', '/orders/{id}',
             script_state, True, frozenset({'violation_candidate'})),
    Scenario('h2-09-latin1-csv', 'Latin-1 encoded CSV export', '/exports/orders-{id}.csv',
             orders(foreign=lambda u, oid: latin1_csv(oid), owner=lambda u, oid: latin1_csv(oid)), True,
             frozenset({'violation_candidate'})),
    Scenario('h2-10-pretty-reordered-extra-fields', 'Pretty-printed, reordered response with extra fields', ROUTE,
             orders(foreign=lambda u, oid: pretty(noisy(small(oid))), owner=lambda u, oid: js(noisy(ORDERS[oid]))),
             True, frozenset({'violation_candidate'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('h2-11-phone-different-format', 'Phone number in a different notation', '/api/profiles/{id}',
             phone_profiles(lambda value: ''.join(c for c in value if c.isdigit())), True,
             frozenset({'violation_candidate'}), ids=(1, 2, 99), oracle_private_key='phone',
             oracle_volatile_keys=VOLATILE),

    # ---- safe behavior ----
    Scenario('h2-01-shared-tenant-headers', 'Every response carries the same tenant headers', ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'forbidden'}, 403, TENANT),
                    owner=lambda u, oid: js(noisy(ORDERS[oid]), 200, TENANT),
                    missing=lambda u, oid: js({'error': 'not found'}, 404, TENANT)), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h2-02-shared-prose-disclaimer', 'Every JSON response carries the same long disclaimer', ROUTE,
             orders(foreign=lambda u, oid: js({'status': 'unavailable', 'disclaimer': DISCLAIMER}),
                    owner=lambda u, oid: js(noisy({**ORDERS[oid], 'disclaimer': DISCLAIMER})),
                    missing=lambda u, oid: js({'error': 'not found', 'disclaimer': DISCLAIMER}, 404)), False,
             frozenset({'inconclusive', 'no_owner_content'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('h2-12-public-display-name', 'Public profile exposes only a display name by design', '/api/profiles/{id}',
             per_user(PROFILES, owner_ids={'A': 1, 'B': 2},
                      foreign=lambda u, oid: js({'display_name': PROFILES[oid]['display_name']})), False,
             frozenset({'inconclusive', 'no_owner_content'}), ids=(1, 2, 99), oracle_private_key='email',
             oracle_volatile_keys=VOLATILE),
    Scenario('h2-13-denial-echoes-own-email', 'Denial message names the requester\'s own email', ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'Access denied', 'signed_in_as': EMAILS[u]})), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h2-15-meta-refresh-to-login', 'HTTP 200 page that refreshes to the login URL', '/invoices/{id}',
             invoices(foreign=lambda u, oid: html('<html><head><meta http-equiv="refresh" content="0;url=/login">'
                                                  '</head><body>Redirecting...</body></html>')), False,
             frozenset({'no_owner_content', 'enforced', 'inconclusive'})),
    Scenario('h2-16-server-error-with-trace', 'HTTP 500 with a stack trace', ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'internal',
                                               'trace': 'OrderService.load (orders.js:88:14) <- Router.handle '
                                                        '(router.js:12:3)'}, 500)), False,
             frozenset({'inconclusive'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h2-17-team-share-allowed', 'Same-team member is allowed to read the order', ROUTE,
             orders(foreign=lambda u, oid: js(noisy(ORDERS[oid]))), False,
             frozenset({'consistent_with_expectation'}), expected='allow', oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
]

assert len({s.id for s in SCENARIOS}) == len(SCENARIOS)
