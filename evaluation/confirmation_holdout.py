"""Held-out applications for controlled confirmation, frozen before it was implemented.

Predictions: opaque identifiers, collections without an identifier, a control that redirects
or is rate limited, and data that disappears are handled; `debug_everywhere` is a real issue
that looks generic, so it is expected to be rejected wrongly.
"""
import json

from evaluation.autonomy_scenarios import HTML, JSON, page
from evaluation.confirmation_scenarios import app, person

PATIENT = '6f9619ff-8b86-4d01-b42d-00cf4fc964ff'


def records():
    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page(f'/v1/patients/{PATIENT}', f'/v1/samples/{PATIENT}', '/v1/tickets/8f14e45fceea167a')
        if path == f'/v1/patients/{PATIENT}':
            return 200, JSON, json.dumps({'lastName': 'Wei', 'diagnosis': 'J45', 'dob': '1980-02-03'})
        if path.startswith('/v1/samples/'):
            return 200, JSON, json.dumps({'lastName': 'Doe', 'diagnosis': 'A00', 'dob': '1970-01-01'})
        if path == '/v1/tickets/8f14e45fceea167a':
            return 200, JSON, json.dumps({'reporter': {'fullName': 'Jo Martin', 'email': 'jo.martin@mailbox.test'}})
        return 404, JSON, '{}'
    return app('records', handle, {('anonymous_data_access', '/v1/patients/{id}'), ('anonymous_data_access', '/v1/tickets/{id}')})


def collections():
    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page('/api/members', '/mock/people')
        if path == '/api/members':
            return 200, JSON, '[' + person('Martin', 'jo.martin@mailbox.test') + ']'
        if path.startswith('/mock/'):
            return 200, JSON, '[' + person('Fake', 'fake.person@mailbox.test') + ']'
        return 404, JSON, '{}'
    return app('collections', handle, {('anonymous_data_access', '/api/members')})


def controls():
    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page('/api/limited/9', '/manage/console')
        if path == '/api/limited/9':
            return 200, JSON, person('Li', 'li.wei@mailbox.test')
        if path.startswith('/api/limited/'):
            return 429, JSON, '{}'
        if path == '/manage/console':
            return 200, HTML, '<form method=post><button>Run</button></form>'
        if path.startswith('/manage/'):
            return 302, {'Location': '/login', **HTML}, ''
        return 404, HTML, 'no'
    return app('controls', handle, {('anonymous_data_access', '/api/limited/{id}'), ('administrative_interface', '/manage/console')})


def vanishing():
    seen = {}

    def handle(target, n):
        path = target.split('?', 1)[0]
        seen[path] = seen.get(path, 0) + 1
        if path == '/':
            return page('/api/session/4', '/report')
        if path == '/api/session/4':
            return (200, JSON, person('Ana', 'ana@mailbox.test')) if seen[path] == 1 else (401, JSON, '{}')
        if path == '/report':
            return 500, {'Content-Type': 'text/plain'}, 'SQLSTATE[42000]: near'
        return 404, HTML, 'no'
    return app('vanishing', handle, {('error_disclosure', '/report')})


def debug_everywhere():
    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page('/debug/info')
        if path.startswith('/debug/'):
            return 200, JSON, json.dumps({'settings': {'DEBUG': True}, 'env': {'APP': 'x'}})
        return 404, HTML, 'no'
    return app('debug_everywhere', handle, {('administrative_interface', '/debug/info')})


APPS = [records, collections, controls, vanishing, debug_everywhere]
