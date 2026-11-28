"""Labelled applications for controlled confirmation (development set).

Every decoy here looks exactly like an issue in one response. Only a repeated request or a
nonexistent control object separates it: sample data returned for any identifier, a shell or
index served for any path, or a condition that does not happen twice.
"""
import json

from evaluation.autonomy_scenarios import HTML, JSON, page
from evaluation.interpretation_scenarios import IssueApp

TRACE = 'Traceback (most recent call last):\n  File "/srv/app/views.py", line 41, in get\nKeyError: 1'


def person(name, mail):
    return json.dumps({'lastName': name, 'email': mail, 'phone': '+33 6 12 34 56 78'})


def app(name, handle, issues):
    return IssueApp(name, handle, set(), issues=set(issues))


def sample_records():
    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page('/api/demo/users/5', '/api/live/users/7')
        if path.startswith('/api/demo/users/'):
            return 200, JSON, person('Sample', 'sample.person@mailbox.test')
        if path == '/api/live/users/7':
            return 200, JSON, person('Lopez', 'ana.lopez@mailbox.test')
        return 404, JSON, '{"error":"not found"}'
    return app('sample_records', handle, {('anonymous_data_access', '/api/live/users/{id}')})


def shells():
    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page('/admin/overview', '/manage/jobs')
        if path.startswith('/admin/'):
            return 200, HTML, '<div id=app></div><table class=skeleton></table><script src="/none.js"></script>'
        if path == '/manage/jobs':
            return 200, HTML, '<h1>Jobs</h1><form method=post action="/manage/jobs/run"><button>Run</button></form>'
        return 404, HTML, 'no'
    return app('shells', handle, {('administrative_interface', '/manage/jobs')})


def listings():
    index = '<title>Index of /{p}</title><h1>Index</h1><a href="../">Parent Directory</a>'

    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page('/browse/', '/files/')
        if path.startswith('/browse'):
            return 200, HTML, index.replace('{p}', 'browse')
        if path.rstrip('/') == '/files':
            return 200, HTML, index.replace('{p}', 'files') + '<a href="a.pdf">a</a>'
        return 404, HTML, 'no'
    return app('listings', handle, {('directory_listing', '/files')})


def transient():
    seen = {}

    def handle(target, n):
        path = target.split('?', 1)[0]
        seen[path] = seen.get(path, 0) + 1
        if path == '/':
            return page('/once', '/always')
        if path == '/once':
            return (500, HTML, f'<pre>{TRACE}</pre>') if seen[path] == 1 else (200, HTML, 'ready')
        if path == '/always':
            return 500, HTML, f'<pre>{TRACE}</pre>'
        return 404, HTML, 'no'
    return app('transient', handle, {('error_disclosure', '/always')})


APPS = [sample_records, shells, listings, transient]
