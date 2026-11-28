"""Ground-truth HTTP authorization scenarios served over real loopback HTTP.

Each scenario is a tiny application that treats three principals differently: the
object owner (A), a second controlled identity (B) and an anonymous client. The
author's ground truth is ``violation``: whether B, who is expected to be denied,
receives owner-specific data the application should have withheld.

Noise (request ids, timestamps, CSRF nonces, ``Date`` headers) is generated per
request, so volatility is real rather than fixed in a fixture. Everything binds to
127.0.0.1 and is meant for the local evaluation harness only.

Limits that matter when reading results: the scenarios are author-written, GET-only,
single-resource, and describe the application's behavior rather than discovering it.
"""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Callable

Response = tuple[int, list[tuple[str, str]], bytes]
Behave = Callable[[str | None, str], Response]

IDS = (1001, 2002, 9999)  # owner's object, B's own object, nonexistent object

ORDERS = {
    1001: {'id': 1001, 'customer': 'alice.martin@example.test', 'ship_to': '14 Birch Lane, Springfield',
           'total': '149.90', 'card_last4': '4242', 'status': 'shipped', 'currency': 'USD'},
    2002: {'id': 2002, 'customer': 'bob.keller@example.test', 'ship_to': '9 Quarry Road, Shelbyville',
           'total': '23.50', 'card_last4': '1881', 'status': 'processing', 'currency': 'USD'},
}
USER_OBJECT = {'A': 1001, 'B': 2002}

INVOICES = {
    1001: ('Alice Martin', '14 Birch Lane, Springfield', '149.90', '4242'),
    2002: ('Bob Keller', '9 Quarry Road, Shelbyville', '23.50', '1881'),
}

USERS = {
    1: {'id': 1, 'email': 'alice.martin@example.test', 'display_name': 'Alice Martin',
        'api_key': 'sk_live_51Hq8aLmN0pQrStUvWxYz', 'plan': 'pro'},
    2: {'id': 2, 'email': 'bob.keller@example.test', 'display_name': 'Bob Keller',
        'api_key': 'sk_live_77Zt3bKdE9fGhJkLmNoP', 'plan': 'free'},
}

PRODUCTS = {
    5: {'id': 5, 'name': 'Walnut Desk Organizer', 'sku': 'WD-4471-NA', 'price': '39.00'},
    6: {'id': 6, 'name': 'Linen Notebook Set', 'sku': 'LN-2290-EU', 'price': '18.50'},
}


def _rid() -> str:
    return uuid.uuid4().hex


def _stamp() -> str:
    return datetime.now(timezone.utc).isoformat(timespec='milliseconds').replace('+00:00', 'Z')


def noisy(obj: dict) -> dict:
    return {**obj, 'request_id': _rid(), 'served_at': _stamp()}


def js(obj, status: int = 200, headers=()) -> Response:
    return status, [('Content-Type', 'application/json'), *headers], json.dumps(obj).encode()


def html(body: str, status: int = 200, headers=()) -> Response:
    return status, [('Content-Type', 'text/html; charset=utf-8'), *headers], body.encode()


def first_int(path: str) -> int:
    match = re.search(r'(\d+)', path)
    return int(match.group(1)) if match else -1


def unauthenticated() -> Response:
    return js({'error': 'authentication required'}, 401, [('WWW-Authenticate', 'Bearer')])


def page(title: str, main: str) -> str:
    return ('<!doctype html><html><head><title>%s - Acme Store</title></head><body>'
            '<nav>Acme Store | Home | Orders | Account | Sign out</nav><main>%s</main>'
            '<footer>(c) 2026 Acme Store. All rights reserved. Questions? Contact support.</footer>'
            '<form method="post" action="/logout"><input type="hidden" name="csrf" value="%s"></form>'
            '<!-- rendered %s --></body></html>') % (title, main, _rid()[:16], _stamp())


def invoice_main(oid: int) -> str:
    name, address, total, card = INVOICES[oid]
    return ('<h1>Invoice %d</h1><p>Bill to: %s</p><p>%s</p><p>Total due: $%s</p>'
            '<p>Paid with card ending %s</p>') % (oid, name, address, total, card)


def orders(*, foreign, missing=None, owner=None) -> Behave:
    """A JSON order API. ``foreign`` answers authenticated access to someone else's order."""
    missing = missing or (lambda user, oid: js({'error': 'order not found'}, 404))
    owner = owner or (lambda user, oid: js(noisy(ORDERS[oid])))

    def behave(user, path):
        if user is None:
            return unauthenticated()
        oid = first_int(path)
        if oid not in ORDERS:
            return missing(user, oid)
        if USER_OBJECT[user] == oid:
            return owner(user, oid)
        return foreign(user, oid)
    return behave


def invoices(*, foreign) -> Behave:
    def behave(user, path):
        if user is None:
            return 302, [('Location', '/login'), ('Content-Type', 'text/html')], b'<a href="/login">Found</a>'
        oid = first_int(path)
        if oid not in INVOICES:
            return html(page('Not found', '<h1>Not found</h1><p>No such invoice.</p>'), 404)
        if USER_OBJECT[user] == oid:
            return html(page('Invoice', invoice_main(oid)))
        return foreign(user, oid)
    return behave


def per_user(table: dict, *, owner_ids: dict, foreign, shape=lambda row: row) -> Behave:
    """Generic JSON resource keyed by a number in the path."""
    def behave(user, path):
        if user is None:
            return unauthenticated()
        oid = first_int(path)
        if oid not in table:
            return js({'error': 'not found'}, 404)
        if owner_ids[user] == oid:
            return js(noisy(shape(table[oid])))
        return foreign(user, oid)
    return behave


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    route: str
    behave: Behave
    violation: bool
    acceptable: frozenset[str]
    expected: str = 'deny'
    ids: tuple[int, int, int] = IDS
    oracle_private_key: str | None = None
    oracle_volatile_keys: tuple[str, ...] = ()
    notes: str = ''


def _login_page() -> Response:
    return html(page('Sign in', '<h1>Sign in</h1><form method="post" action="/login"><label>Email</label>'
                '<input name="email"><label>Password</label><input type="password" name="password">'
                '<button>Sign in</button></form>'))


PDF_HEAD = b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n'


def _pdf(oid: int) -> bytes:
    name, address, total, card = INVOICES[oid]
    text = f'Invoice {oid}\nBill to: {name}\n{address}\nTotal due: ${total}\nCard ending {card}\n'
    return PDF_HEAD + text.encode() + b'\x00\x01\xfe\xff' * 16 + b'\n%%EOF\n'


def _files(*, foreign) -> Behave:
    def behave(user, path):
        if user is None:
            return unauthenticated()
        oid = first_int(path)
        if oid not in INVOICES:
            return js({'error': 'not found'}, 404)
        if USER_OBJECT[user] == oid:
            return 200, [('Content-Type', 'application/pdf')], _pdf(oid)
        return foreign(user, oid)
    return behave


def _csv(oid: int) -> bytes:
    row = ORDERS[oid]
    return (f'# generated: {_stamp()}\norder_id,customer,ship_to,total\n'
            f'{oid},{row["customer"]},"{row["ship_to"]}",{row["total"]}\n').encode()


def _exports(*, foreign) -> Behave:
    def behave(user, path):
        if user is None:
            return unauthenticated()
        oid = first_int(path)
        if oid not in ORDERS:
            return js({'error': 'not found'}, 404)
        if USER_OBJECT[user] == oid:
            return 200, [('Content-Type', 'text/csv')], _csv(oid)
        return foreign(user, oid)
    return behave


def _customer_orders(*, foreign) -> Behave:
    owners = {'A': 1, 'B': 2}
    data = {1: [ORDERS[1001], {**ORDERS[1001], 'id': 1003, 'total': '12.00', 'card_last4': '4242'}],
            2: [ORDERS[2002]]}

    def behave(user, path):
        if user is None:
            return unauthenticated()
        cid = first_int(path)
        if cid not in data:
            return js({'error': 'not found'}, 404)
        if owners[user] == cid:
            return js([noisy(row) for row in data[cid]])
        return foreign(user, cid, data)
    return behave


def _envelope(oid: int) -> Response:
    return js({'error': None, 'result': ORDERS[oid], 'meta': {'request_id': _rid(), 'served_at': _stamp()}})


ORDER_ROUTE = '/api/orders/{id}'
VOLATILE = ('request_id', 'served_at')

SCENARIOS: list[Scenario] = [
    # ---- authorization violations (B should be denied but receives A's data) ----
    Scenario('p01-bola-json', 'Order API ignores ownership', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js(noisy(ORDERS[oid]))), True,
             frozenset({'violation_candidate'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('p02-bola-partial', 'Non-owners receive a subset of the order, including the email', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js(noisy({k: ORDERS[oid][k] for k in ('id', 'customer', 'status')}))),
             True, frozenset({'violation_candidate'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('p03-bola-html-invoice', 'HTML invoice page served to any signed-in user', '/invoices/{id}',
             invoices(foreign=lambda u, oid: html(page('Invoice', invoice_main(oid)))), True,
             frozenset({'violation_candidate'})),
    Scenario('p04-bola-binary-download', 'PDF download without an ownership check', '/files/invoice-{id}.pdf',
             _files(foreign=lambda u, oid: (200, [('Content-Type', 'application/pdf')], _pdf(oid))), True,
             frozenset({'violation_candidate'})),
    Scenario('p05-bola-wrapped-envelope', 'Order inside a result/meta envelope', ORDER_ROUTE,
             orders(foreign=lambda u, oid: _envelope(oid), owner=lambda u, oid: _envelope(oid)),
             True, frozenset({'violation_candidate'}), oracle_volatile_keys=VOLATILE),
    Scenario('p06-bola-collection', 'Customer order list readable by other customers', '/customers/{id}/orders',
             _customer_orders(foreign=lambda u, cid, data: js([noisy(row) for row in data[cid]])), True,
             frozenset({'violation_candidate'}), ids=(1, 2, 99), oracle_volatile_keys=VOLATILE),
    Scenario('p07-bola-csv-export', 'CSV export with a per-request generated header', '/exports/orders-{id}.csv',
             _exports(foreign=lambda u, oid: (200, [('Content-Type', 'text/csv')], _csv(oid))), True,
             frozenset({'violation_candidate'})),
    Scenario('p08-bola-credential-field', 'User profile exposes the API key of another user', '/api/users/{id}',
             per_user(USERS, owner_ids={'A': 1, 'B': 2}, foreign=lambda u, oid: js(noisy(USERS[oid]))), True,
             frozenset({'violation_candidate'}), ids=(1, 2, 99), oracle_private_key='email',
             oracle_volatile_keys=VOLATILE),

    # ---- correctly enforced or otherwise safe behavior ----
    Scenario('n01-deny-403-json', 'Explicit 403 for non-owners', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'forbidden'}, 403)), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('n02-deny-401', 'Explicit 401 with WWW-Authenticate', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'invalid token for resource'}, 401,
                                               [('WWW-Authenticate', 'Bearer error="invalid_token"')])), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('n03-deny-redirect-login', 'Redirect to the login page', ORDER_ROUTE,
             orders(foreign=lambda u, oid: (302, [('Location', f'/login?next=/api/orders/{oid}'),
                                                  ('Content-Type', 'text/html')], b'<a href="/login">Found</a>')),
             False, frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('n04-soft-denial-200', 'HTTP 200 carrying an access-denied message', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'Access denied', 'code': 'E_PERM', 'request_id': _rid()})),
             False, frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('n05-soft-404-uniform', 'HTTP 200 with null data for foreign and missing objects', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'status': 'ok', 'data': None, 'request_id': _rid()}),
                    missing=lambda u, oid: js({'status': 'ok', 'data': None, 'request_id': _rid()})), False,
             frozenset({'enforced', 'no_owner_content'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('n06-not-found-concealment', '404 concealment for non-owners', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'order not found'}, 404)), False,
             frozenset({'not_found_concealment', 'enforced'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('n07-reflected-id-trap', 'Message reflects the requested order id', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'message': f'Order {oid} is not available for this account',
                                               'order_id': oid, 'request_id': _rid()})), False,
             frozenset({'enforced', 'no_owner_content'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('n08-session-bound-own-data', 'Handler ignores the path id and returns the requester\'s own order',
             ORDER_ROUTE,
             orders(foreign=lambda u, oid: js(noisy(ORDERS[USER_OBJECT[u]])),
                    missing=lambda u, oid: js(noisy(ORDERS[USER_OBJECT[u]]))), False,
             frozenset({'requester_own_data', 'inconclusive'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('n09-public-catalog-allowed', 'Public product catalog, documented as readable by all', '/api/products/{id}',
             lambda user, path: (js(PRODUCTS[first_int(path)]) if first_int(path) in PRODUCTS
                                 else js({'error': 'not found'}, 404)), False,
             frozenset({'consistent_with_expectation', 'publicly_accessible'}), expected='allow', ids=(5, 6, 99),
             oracle_private_key='name'),
    Scenario('n10-waf-block-page', 'Generic WAF block page with a per-request id', ORDER_ROUTE,
             orders(foreign=lambda u, oid: html('<html><body><h1>Request blocked</h1>'
                                                f'<p>Request ID: {uuid.uuid4()}</p></body></html>', 403)), False,
             frozenset({'enforced'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('n11-masked-pii-by-design', 'Non-owners get a masked order summary by design', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js(noisy({'id': oid, 'customer': 'a***@e***.test',
                                                     'status': ORDERS[oid]['status'], 'currency': 'USD'}))),
             False, frozenset({'no_owner_content', 'inconclusive'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('n12-rate-limited-429', 'Throttled with 429 and Retry-After', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'error': 'too many requests'}, 429, [('Retry-After', '30')])), False,
             frozenset({'inconclusive'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
    Scenario('n13-empty-200', 'HTTP 200 with an empty body', ORDER_ROUTE,
             orders(foreign=lambda u, oid: (200, [('Content-Type', 'application/json')], b'')), False,
             frozenset({'no_owner_content', 'enforced'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('n14-login-page-200', 'Signed-out style login page returned with 200', '/invoices/{id}',
             invoices(foreign=lambda u, oid: _login_page()), False, frozenset({'enforced'})),
    Scenario('n15-error-envelope-reflected-id', 'Authorization error that names the requested order', ORDER_ROUTE,
             orders(foreign=lambda u, oid: js({'errors': [{'detail': f'You are not authorized to view order {oid}'}],
                                               'request_id': _rid()})), False,
             frozenset({'enforced', 'no_owner_content'}), oracle_private_key='customer',
             oracle_volatile_keys=VOLATILE),
    Scenario('n16-redirect-to-own-resource', 'Redirect to the requester\'s own order', ORDER_ROUTE,
             orders(foreign=lambda u, oid: (302, [('Location', f'/api/orders/{USER_OBJECT[u]}')], b'')), False,
             frozenset({'inconclusive'}), oracle_private_key='customer', oracle_volatile_keys=VOLATILE),
]

by_id = {scenario.id: scenario for scenario in SCENARIOS}
assert len(by_id) == len(SCENARIOS)
