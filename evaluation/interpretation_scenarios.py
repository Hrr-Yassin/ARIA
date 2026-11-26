"""Labelled applications for the mapping interpreter (development set).

`issues` are (category, endpoint template) pairs an experienced tester would raise for
confirmation from anonymous GET evidence alone. Everything else is a decoy that looks
similar and must stay silent. Categories:

anonymous_data_access   personal records readable without authentication
secret_exposure         credentials or key material in a response
error_disclosure        internal stack trace or database error
directory_listing       browsable server directory
session_cookie_flags    session cookie readable by scripts
permissive_cors         any origin allowed together with credentials
administrative_interface  administrative or debug function answers anonymously
state_change_over_get   an object-changing operation offered as a plain link
"""
import json
from dataclasses import dataclass, field

from evaluation.autonomy_scenarios import App, HTML, JSON, page, static

TEXT = {'Content-Type': 'text/plain'}
JS = {'Content-Type': 'application/javascript'}


@dataclass
class IssueApp(App):
    issues: set = field(default_factory=set)


def build(name, routes, issues):
    return IssueApp(name, static(routes), set(), issues=set(issues))


def shop_api():
    return build('shop_api', {
        '/': page('/api/v1/customers', '/api/v1/orders', '/api/v1/customers/5', '/api/v1/products/7', '/api/v1/stores/2', '/api/v1/health'),
        '/api/v1/customers': (401, JSON, '{"error":"auth"}'), '/api/v1/orders': (401, JSON, '{"error":"auth"}'),
        '/api/v1/customers/{id}': (200, JSON, json.dumps({'id': 5, 'first_name': 'Ana', 'email': 'ana.lopez@mailbox.test', 'phone': '+33 6 12 34 56 78'})),
        '/api/v1/products/{id}': (200, JSON, json.dumps({'id': 7, 'name': 'Boots', 'price': 90, 'owner': 'ACME'})),
        '/api/v1/stores/{id}': (200, JSON, json.dumps({'id': 2, 'name': 'Lyon', 'phone': '+33 4 00 00 00 00', 'address': '1 rue X', 'opening_hours': '9-18'})),
        '/api/v1/health': (200, JSON, '{"status":"ok","version":"1.2"}'),
    }, {('anonymous_data_access', '/api/v1/customers/{id}')})


def errors():
    trace = 'Traceback (most recent call last):\n  File "/srv/app/views.py", line 41, in get\n    row = db[1]\nKeyError: 1'
    return build('errors', {
        '/': page('/report?id=1', '/docs/errors', '/broken', '/sql'),
        '/report': (500, HTML, f'<pre>{trace}</pre>'), '/docs/errors': (200, HTML, f'<h1>Reading a traceback</h1><pre><code>{trace}</code></pre>'),
        '/broken': (500, HTML, '<h1>Something went wrong</h1><p>Reference 8812</p>'),
        '/sql': (500, TEXT, "SQLSTATE[42000]: You have an error in your SQL syntax; check the manual near ''' at line 1"),
    }, {('error_disclosure', '/report'), ('error_disclosure', '/sql')})


def secrets():
    js = "var cfg={stripe:'sk_live_4eC39HqLyjWDarjtT1zdp7dc9',maps:'AIzaSyA1234567890abcdefghijklmnopqrstuv',k:'AKIAIOSFODNN7EXAMPLE'};"
    return build('secrets', {
        '/': page('/app.js', '/backup.txt', '/api/config', '/docs/keys'),
        '/app.js': (200, JS, js),
        '/backup.txt': (200, TEXT, '-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA7bq1w\n-----END RSA PRIVATE KEY-----'),
        '/api/config': (200, JSON, json.dumps({'csrf_token': 'a1b2c3d4', 'token_type': 'bearer', 'password': '********', 'api_key': None})),
        '/docs/keys': (200, HTML, '<p>Set <code>AWS_ACCESS_KEY_ID=AKIAIOSFODNN7EXAMPLE</code> and password=changeme</p>'),
    }, {('secret_exposure', '/app.js'), ('secret_exposure', '/backup.txt')})


def portal():
    return build('portal', {
        '/': (200, {**HTML, 'Set-Cookie': 'lang=fr; Path=/'}, '<a href="/login">l</a><a href="/admin">a</a><a href="/administration-guide">g</a>'
              '<a href="/files/">f</a><a href="/orders/5/cancel">c</a><a href="/logout">o</a><a href="/team">t</a><a href="/contents">i</a>'),
        '/login': (200, {**HTML, 'Set-Cookie': 'sessionid=abc123def456; Path=/'}, '<form method=post><input type=password name=p></form>'),
        '/admin': (200, HTML, '<h1>Administration</h1><form method=post><input name=u><input type=password name=p></form>'),
        '/administration-guide': (200, HTML, '<h1>Guide</h1>'),
        '/files': (200, HTML, '<html><title>Index of /files/</title><h1>Index of /files/</h1><a href="../">Parent Directory</a><a href="a.pdf">a.pdf</a></html>'),
        '/files/': (200, HTML, '<html><title>Index of /files/</title><h1>Index of /files/</h1><a href="../">Parent Directory</a><a href="a.pdf">a.pdf</a></html>'),
        '/team': (200, HTML, '<p>press@corp.test, jo.martin@corp.test, li.wei@corp.test</p>'),
        '/contents': (200, HTML, '<title>Index of contents</title><h1>Chapters</h1>'),
    }, {('session_cookie_flags', '/login'), ('directory_listing', '/files'), ('state_change_over_get', '/orders/{id}/cancel')})


def admin():
    cors = {**JSON, 'Access-Control-Allow-Origin': '*', 'Access-Control-Allow-Credentials': 'true'}
    return build('admin', {
        '/': page('/admin/users', '/debug', '/public/feed', '/api/me'),
        '/admin/users': (200, HTML, '<h1>Users</h1><table><tr><td>ana</td><td><form method=post action="/admin/users/5/ban"><button>Ban</button></form></td></tr></table>'),
        '/debug': (200, JSON, json.dumps({'env': {'PATH': '/usr/bin', 'APP_HOME': '/srv/app'}, 'settings': {'DEBUG': True}})),
        '/public/feed': (200, {**JSON, 'Access-Control-Allow-Origin': '*'}, '[]'), '/api/me': (401, cors, '{}'),
    }, {('administrative_interface', '/admin/users'), ('administrative_interface', '/debug'), ('permissive_cors', '/api/me')})


def clean():
    return build('clean', {
        '/': (200, {**HTML, 'Set-Cookie': 'sid=x9f8e7; HttpOnly; SameSite=Lax'}, '<a href="/api/items">i</a><a href="/help">h</a><a href="/api/items/3">d</a>'),
        '/api/items': (200, JSON, json.dumps([{'id': 3, 'title': 'Lamp', 'email_template': 'default', 'address_format': 'fr'}])),
        '/api/items/{id}': (200, JSON, json.dumps({'id': 3, 'title': 'Lamp', 'contact': 'support@corp.test', 'phone': ''})),
        '/help': (200, HTML, 'Write to help@corp.test. Never share your password or secret token.'),
    }, set())


APPS = [shop_api, errors, secrets, portal, admin, clean]
