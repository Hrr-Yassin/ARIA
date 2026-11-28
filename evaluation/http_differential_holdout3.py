"""Third held-out adversarial set, written after the charset, phone-key and embedded-JSON changes.

Holdouts 1 and 2 were used for tuning and are contaminated. This set targets the failure
modes of those newer mechanisms and of the byte-identity rule.

Predictions recorded before the first run:
  expected miss (both modes):   h3-04 phone written without a plus sign, with dot separators
  expected pair-mode false positives (shared content, no controls to subtract it):
                                h3-10 shared support phone in a generic error page,
                                h3-12 shared site configuration in a script blob,
                                h3-15 single-page-app shell that is byte-identical for everyone
  everything else is expected to be handled.
No analyzer change may follow the first run of this set without being reported as one.
"""
from __future__ import annotations

import json
import time

from evaluation.http_differential_holdout import ROUTE, VOLATILE, custom, rid, stamp
from evaluation.http_differential_scenarios import (ORDERS, USER_OBJECT, Scenario, first_int, html, js, noisy,
                                                     orders)

SITE = '{"siteName":"Acme Store","supportEmail":"support@acme.test","region":"eu-west-1"}'
NEXT = ('<!doctype html><html><head><meta name="csrf" content="%s"></head><body><div id="__next">Loading...</div>'
        '<script id="__NEXT_DATA__" type="application/json">%s</script></body></html>')
SHELL = ('<!doctype html><html><head><title>Acme</title></head><body><div id="root"></div>'
         '<script src="/static/app.4471.js"></script></body></html>')
PHONES = {1001: '(555) 010-4477', 2002: '(555) 010-9921'}


def vendor_headers() -> list:
    return [('X-Powered-By', 'Express'), ('X-Request-Start', str(time.time_ns() // 1_000))]


def login():
    return 302, [('Location', '/login'), ('Content-Type', 'text/html')], b'<a href="/login">Found</a>'


def site(owner, foreign, missing=lambda: html('<h1>Not found</h1>', 404)):
    def behave(user, path):
        oid = first_int(path)
        if user is None:
            return login()
        if oid not in (1001, 2002):
            return missing()
        return owner(oid) if USER_OBJECT[user] == oid else foreign(user, oid)
    return behave


def next_page(oid: int) -> tuple:
    state = {'props': {'pageProps': {'order': {k: ORDERS[oid][k] for k in ('customer', 'ship_to', 'total')}}},
             'buildId': 'b-7f3a9c'}
    return html(NEXT % (rid(), json.dumps(state)))


def assigned_state(oid: int) -> tuple:
    state = json.dumps({'customer': ORDERS[oid]['customer'], 'ship_to': ORDERS[oid]['ship_to']})
    return html(f'<!doctype html><html><body><div id="app"></div><meta name="csrf" content="{rid()}">'
                f'<script>window.__INITIAL_STATE__ = {state};</script></body></html>')


def latin1_invoice(oid: int) -> tuple:
    people = {1001: ('Jörg Müller', 'joerg.mueller@example.test', '12 Königsallee, Düsseldorf'),
              2002: ('Bob Keller', 'bob.keller@example.test', '9 Quarry Road, Shelbyville')}[oid]
    page = (f'<html><body><h1>Rechnung {oid}</h1><p>{people[0]} ({people[1]})</p><p>{people[2]}</p>'
            f'<span class="nonce">{rid()}</span></body></html>')
    return 200, [('Content-Type', 'text/html; charset=iso-8859-1')], page.encode('latin-1')


def xml_attrs(oid: int) -> tuple:
    row = ORDERS[oid]
    name = 'Alice Martin' if oid == 1001 else 'Bob Keller'
    return custom(200, 'application/xml', (f'<?xml version="1.0"?><order><customer email="{row["customer"]}" '
                                           f'name="{name}"/><generated>{stamp()}</generated></order>').encode())


def yaml_config(oid: int) -> tuple:
    key = {1001: 'sk_live_51Hq8aLmN0pQrStUvWxYz', 2002: 'sk_live_77Zt3bKdE9fGhJkLmNoP'}[oid]
    return custom(200, 'text/yaml', f'api_key: {key}\nplan: pro\nupdated: {stamp()}\n'.encode())


def numeric(oid: int) -> tuple:
    data = {1001: {'balance': 5231.17, 'account_no': 40012345}, 2002: {'balance': 88.4, 'account_no': 40098765}}[oid]
    return js(noisy(data))


def phones(fmt):
    def behave(user, path):
        oid = first_int(path)
        if user is None:
            return js({'error': 'authentication required'}, 401)
        if oid not in PHONES:
            return js({'error': 'not found'}, 404)
        value = PHONES[oid] if USER_OBJECT[user] == oid else fmt(PHONES[oid])
        return js(noisy({'phone': value}))
    return behave


def phone_page(content: str) -> str:
    return ('<!doctype html><html><head><title>Acme Store</title></head><body>'
            '<div class="topbar">Acme Store | Home | Orders | Account | Sign out</div>'
            f'<div class="content">{content}</div>'
            '<div class="footer">Acme Store - Call us on +44 20 7946 0958</div>'
            f'<span class="nonce">{rid()[:16]}</span></body></html>')


def phone_site(foreign):
    def behave(user, path):
        oid = first_int(path)
        if user is None:
            return login()
        if oid not in (1001, 2002):
            return html(phone_page('<h1>Not found</h1>'), 404)
        if USER_OBJECT[user] == oid:
            return html(phone_page(f'<h1>Invoice {oid}</h1><p>Bill to: Alice Martin</p><p>Total due: $149.90</p>'))
        return foreign(user, oid)
    return behave


def configured(body: str) -> str:
    return ('<!doctype html><html><body><div id="app">%s</div>'
            f'<script type="application/json" id="site">{SITE}</script>'
            f'<span class="nonce">{rid()[:16]}</span></body></html>') % body


def own_state(user, oid) -> tuple:
    return next_page(USER_OBJECT[user])


SCENARIOS: list[Scenario] = [
    # ---- violations ----
    Scenario('h3-01-next-data-blob', 'Owner data inside a __NEXT_DATA__ JSON script', '/orders/{id}',
             site(next_page, lambda u, oid: next_page(oid)), True, frozenset({'violation_candidate'})),
    Scenario('h3-02-window-state-assignment', 'Owner data in window.__INITIAL_STATE__ assignment', '/orders/{id}',
             site(assigned_state, lambda u, oid: assigned_state(oid)), True, frozenset({'violation_candidate'})),
    Scenario('h3-03-latin1-html-invoice', 'Latin-1 HTML invoice with non-ASCII names', '/invoices/{id}',
             site(latin1_invoice, lambda u, oid: latin1_invoice(oid)), True, frozenset({'violation_candidate'})),
    Scenario('h3-04-phone-dot-notation', 'Phone number rewritten with dot separators and no plus sign', '/api/phones/{id}',
             phones(lambda value: value.replace('(', '').replace(') ', '.').replace('-', '.')), True,
             frozenset({'violation_candidate'}), oracle_private_key='phone', oracle_volatile_keys=VOLATILE),
    Scenario('h3-05-xml-attribute-leak', 'Owner email and name as XML attributes', ROUTE,
             orders(foreign=lambda u, oid: xml_attrs(oid), owner=lambda u, oid: xml_attrs(oid)), True,
             frozenset({'violation_candidate'})),
    Scenario('h3-06-yaml-credential', 'Account configuration exposing an API key', '/config/{id}.yaml',
             orders(foreign=lambda u, oid: yaml_config(oid), owner=lambda u, oid: yaml_config(oid)), True,
             frozenset({'violation_candidate'})),
    Scenario('h3-07-leak-in-redirect-location', 'Redirect target embeds the owner email', ROUTE,
             orders(foreign=lambda u, oid: (302, [('Location', f'/receipts/{ORDERS[oid]["customer"]}/{oid}')], b'')),
             True, frozenset({'violation_candidate'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h3-09-numeric-account-fields', 'Balance and account number of another user', '/api/accounts/{id}',
             orders(foreign=lambda u, oid: numeric(oid), owner=lambda u, oid: numeric(oid)), True,
             frozenset({'violation_candidate'}), oracle_volatile_keys=VOLATILE),

    # ---- safe behavior ----
    Scenario('h3-10-shared-support-phone', 'Generic error page repeating the shared support phone', '/invoices/{id}',
             phone_site(lambda u, oid: html(phone_page('<h1>Something went wrong</h1><p>Please try again later.</p>'))),
             False, frozenset({'no_owner_content', 'inconclusive'})),
    Scenario('h3-11-noisy-vendor-headers', 'Per-request vendor headers on every response', ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'forbidden'}, 403, vendor_headers()),
                    owner=lambda u, oid: js(noisy(ORDERS[oid]), 200, vendor_headers())), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h3-12-shared-site-config-script', 'Site configuration blob repeated in every page', '/orders/{id}',
             site(lambda oid: html(configured(f'<h1>Invoice {oid}</h1><p>Bill to: Alice Martin</p>')),
                  lambda u, oid: html(configured('<p>Nothing to see here.</p>')),
                  missing=lambda: html(configured('<h1>Not found</h1>'), 404)), False,
             frozenset({'no_owner_content', 'inconclusive'})),
    Scenario('h3-13-own-data-in-script-state', 'Session-bound page embeds the requester\'s own order', '/orders/{id}',
             site(next_page, own_state, missing=lambda: next_page(2002)), False,
             frozenset({'requester_own_data', 'inconclusive'})),
    Scenario('h3-14-soap-fault-200', 'SOAP fault saying Access Denied with HTTP 200', ROUTE,
             orders(foreign=lambda u, oid: custom(200, 'text/xml', (
                 '<soap:Envelope><soap:Body><soap:Fault><faultcode>soap:Client</faultcode>'
                 '<faultstring>Access Denied</faultstring></soap:Fault></soap:Body></soap:Envelope>').encode()),
                    owner=lambda u, oid: xml_attrs(oid)), False, frozenset({'enforced'})),
    Scenario('h3-15-spa-shell-identical', 'Single-page-app shell that is identical for everyone', '/orders/{id}',
             lambda user, path: html(SHELL), False,
             frozenset({'consistent_with_expectation', 'publicly_accessible', 'inconclusive',
                        'no_owner_content'})),
    Scenario('h3-16-canonical-locale-redirect', 'Everyone is redirected to a locale-prefixed path', ROUTE,
             orders(foreign=lambda u, oid: (301, [('Location', f'/en/api/orders/{oid}')], b''),
                    owner=lambda u, oid: (301, [('Location', f'/en/api/orders/{oid}')], b'')), False,
             frozenset({'inconclusive'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('h3-17-problem-details-403', 'RFC 7807 problem details with HTTP 403', ROUTE,
             orders(foreign=lambda u, oid: custom(403, 'application/problem+json', json.dumps({
                 'type': 'https://api.acme.test/problems/forbidden', 'title': 'Forbidden', 'status': 403,
                 'detail': 'The authenticated user may not access this order.'}).encode())), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
]

assert len({s.id for s in SCENARIOS}) == len(SCENARIOS)
