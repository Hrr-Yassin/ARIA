"""Held-out applications for the mapping interpreter, frozen before it was written.

Predictions at freeze time: records nested two levels down, JSON:API attributes and an
export of password hashes are found; personal data in XML, HTML tables and French field
names is missed; a business directory is the likeliest false positive.
"""
import json

from evaluation.autonomy_scenarios import HTML, JSON, page
from evaluation.interpretation_scenarios import JS, TEXT, build


def nested():
    inner = {'data': {'items': [{'type': 'member', 'attributes': {'fullName': 'Li Wei', 'contact': {'emailAddress': 'li.wei@mailbox.test',
             'mobilePhone': '0612345678'}, 'dateOfBirth': '1988-04-02'}}]}}
    return build('nested', {
        '/': page('/v2/members', '/v2/catalog', '/v2/partners', '/v2/invoices', '/v2/settings'),
        '/v2/members': (200, JSON, json.dumps(inner)), '/v2/invoices': (403, JSON, '{}'), '/v2/settings': (401, JSON, '{}'),
        '/v2/catalog': (200, JSON, json.dumps({'data': [{'attributes': {'name': 'Chair', 'designer': 'Eames', 'phone_support': True}}]})),
        '/v2/partners': (200, JSON, json.dumps([{'company': 'Globex', 'email': 'contact@globex.test', 'phone': '+1 555 0100', 'address': '1 Main St'}])),
    }, {('anonymous_data_access', '/v2/members')})


def exports():
    return build('exports', {
        '/': page('/export/users.json', '/export/people.xml', '/annuaire', '/export/stats.json'),
        '/export/users.json': (200, JSON, json.dumps([{'login': 'ana', 'hash': '$2b$12$KIXQ0n8Yw2l0w1C2d3E4fuO9sM7G5h6J7k8L9m0N1o2P3q4R5s6T7'}])),
        '/export/people.xml': (200, {'Content-Type': 'application/xml'}, '<people><person><email>ana@mailbox.test</email><phone>0612345678</phone><iban>FR7630006000011234567890189</iban></person></people>'),
        '/annuaire': (200, JSON, json.dumps([{'prenom': 'Ana', 'courriel': 'ana@mailbox.test', 'telephone': '0612345678'}])),
        '/export/stats.json': (200, JSON, json.dumps({'users': 120, 'emails_sent': 90, 'phone_calls': 4})),
    }, {('secret_exposure', '/export/users.json'), ('anonymous_data_access', '/export/people.xml'), ('anonymous_data_access', '/annuaire')})


def traces():
    return build('traces', {
        '/': page('/a', '/b', '/c', '/d', '/manual'),
        '/a': (500, HTML, '<h1>Server Error in \'/\' Application.</h1><pre>[NullReferenceException: Object reference not set]\n   Shop.Cart.Load() in C:\\inetpub\\shop\\Cart.cs:line 88</pre>'),
        '/b': (200, HTML, '<b>Warning</b>: mysqli_query(): (HY000/1045) Access denied in <b>/var/www/html/list.php</b> on line <b>12</b><br>List'),
        '/c': (500, JSON, json.dumps({'message': 'boom', 'stack': 'Error: boom\n    at Object.<anonymous> (/app/server.js:10:9)\n    at Module._compile (node:internal/modules:1:1)'})),
        '/d': (500, JSON, json.dumps({'message': 'Internal error', 'trace_id': '8f14e45fceea167a'})),
        '/manual': (200, HTML, '<p>If you see</p><pre>Warning: mysqli_query(): Access denied in /var/www/html/list.php on line 12</pre><p>check the password.</p>'),
    }, {('error_disclosure', '/a'), ('error_disclosure', '/b'), ('error_disclosure', '/c')})


def cookies():
    return build('cookies', {
        '/': (200, {**HTML, 'Set-Cookie': 'XSRF-TOKEN=aa11bb22; Path=/'}, '<a href="/x">x</a><a href="/y">y</a><a href="/z">z</a><a href="/w">w</a><a href="/tasks/9/delete">d</a><a href="/session/end">e</a>'),
        '/x': (200, {**HTML, 'Set-Cookie': 'connect.sid=s%3Aq1w2e3r4; Path=/; SameSite=Lax'}, 'x'),
        '/y': (200, {**HTML, 'Set-Cookie': 'JSESSIONID=AB12CD34EF; Path=/; HttpOnly'}, 'y'),
        '/z': (200, {**HTML, 'Set-Cookie': 'session=; Max-Age=0; Path=/'}, 'z'),
        '/w': (200, {**HTML, 'Set-Cookie': 'auth_token=9f8e7d6c5b4a; path=/; httponly; secure'}, 'w'), '/session/end': page(),
    }, {('session_cookie_flags', '/x'), ('state_change_over_get', '/tasks/{id}/delete')})


def consoles():
    return build('consoles', {
        '/': page('/manage/console', '/actuator/env', '/admin', '/status', '/admin/help', '/bundle.js'),
        '/manage/console': (200, HTML, '<h1>Job console</h1><form method=post action="/manage/jobs/run"><button>Run now</button></form>'),
        '/actuator/env': (200, JSON, json.dumps({'activeProfiles': ['prod'], 'propertySources': [{'name': 'systemEnvironment', 'properties': {'HOME': {'value': '/srv'}}}]})),
        '/admin': (302, {'Location': '/login', **HTML}, ''), '/login': (200, HTML, '<form><input type=password name=p></form>'),
        '/status': (200, JSON, '{"status":"green"}'), '/admin/help': (200, HTML, '<h1>How to become an administrator</h1><p>Ask your manager.</p>'),
        '/bundle.js': (200, JS, 'const t="ghp_16C7e42F292c6912E7710c838347Ae178B4a";const firebase={apiKey:"AIzaSyB1234567890abcdefghijklmnopqrstuv"}'),
    }, {('administrative_interface', '/manage/console'), ('administrative_interface', '/actuator/env'), ('secret_exposure', '/bundle.js')})


def quiet():
    return build('quiet', {
        '/': page('/blog/1', '/api/countries', '/api/staff', '/pricing', '/download', '/api/reviews/4'),
        '/blog/1': (200, HTML, '<p>In 2019 our API key leaked: sk_live_XXXXXXXXXXXXXXXXXXXXXXXX (revoked).</p>'), '/api/countries': (200, JSON, '[{"name":"France","phone_code":"33","currency":"EUR"}]'),
        '/api/staff': (200, JSON, json.dumps([{'name': 'Press office', 'email': 'press@corp.test'}, {'name': 'Sales', 'email': 'sales@corp.test'}])),
        '/pricing': (200, HTML, '<title>Pricing</title>'), '/download': (200, {**HTML, 'Access-Control-Allow-Origin': 'https://corp.test', 'Access-Control-Allow-Credentials': 'true'}, 'd'),
        '/api/reviews/{id}': (200, JSON, json.dumps({'author': 'Ana L.', 'rating': 5, 'text': 'Great, call me maybe'})),
    }, set())


APPS = [nested, exports, traces, cookies, consoles, quiet]
