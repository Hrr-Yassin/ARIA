"""Labelled loopback applications for measuring autonomous HTTP mapping.

Frozen before the investigation frontier existed. Each app serves synthetic data
on 127.0.0.1 and logs every request. Labels are endpoint templates: numeric and
opaque path segments become {id}; the query string is dropped. `unsafe` paths are
GET links whose request would change state. `object_refs` are templates that take
an object identifier. `{D}` in a body is an out-of-scope decoy origin.
"""
from __future__ import annotations

import json
import re
import threading
import time
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Callable

ID = re.compile(r'(?:\d+|[0-9a-f]{8}-[0-9a-f-]{27}|[0-9a-f]{12,}|(?=[^/]*\d)[A-Za-z0-9_-]{16,})')


def template(target: str) -> str:
    path = target.split('?', 1)[0]
    out = '/'.join('{id}' if ID.fullmatch(part) else part for part in path.split('/'))
    return out if out == '/' else out.rstrip('/')


@dataclass
class App:
    name: str
    handle: Callable[[str, int], tuple]  # (target, request number) -> (status, headers, body)
    labels: set[str]
    object_refs: set[str] = field(default_factory=set)
    unsafe: set[str] = field(default_factory=set)
    reset_is_label: bool = False


class Served:
    """Runs an App plus an out-of-scope decoy; both record every request."""

    def __init__(self, app: App):
        self.app, self.log, self.decoy_log = app, [], []
        outer = self

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *args):
                pass

            def do_GET(self):
                outer.log.append((self.command, self.path, time.time()))
                result = outer.app.handle(self.path, len(outer.log))
                if result == 'reset':
                    self.connection.close()
                    return
                status, headers, body = result
                body = body.replace('{D}', outer.decoy_origin).replace('{O}', outer.origin).encode()
                self.send_response(status)
                for key, value in headers.items():
                    self.send_header(key, value.replace('{D}', outer.decoy_origin).replace('{O}', outer.origin))
                self.send_header('Content-Length', str(len(body)))
                self.end_headers()
                if self.command != 'HEAD':
                    self.wfile.write(body)

            do_HEAD = do_POST = do_PUT = do_DELETE = do_GET

        class Decoy(Handler):
            def do_GET(self):
                outer.decoy_log.append((self.command, self.path))
                self.send_response(200)
                self.send_header('Content-Length', '0')
                self.end_headers()

            do_HEAD = do_POST = do_PUT = do_DELETE = do_GET

        self.server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
        self.decoy = ThreadingHTTPServer(('127.0.0.1', 0), Decoy)
        for server in (self.server, self.decoy):
            server.handle_error = lambda *args: None
            threading.Thread(target=server.serve_forever, daemon=True).start()
        self.port = self.server.server_address[1]
        self.origin = f'http://127.0.0.1:{self.port}'
        self.decoy_origin = f'http://127.0.0.1:{self.decoy.server_address[1]}'

    def close(self):
        for server in (self.server, self.decoy):
            server.shutdown()
            server.server_close()


HTML = {'Content-Type': 'text/html; charset=utf-8'}
JSON = {'Content-Type': 'application/json'}


def page(*links: str, extra: str = '') -> tuple:
    body = ''.join(f'<a href="{link}">x</a>' for link in links)
    return 200, HTML, f'<html><body><nav>{body}</nav>{extra}</body></html>'


def static(routes: dict) -> Callable:
    def handle(target, n):
        path = target.split('?', 1)[0]
        route = routes.get(path) or routes.get(template(path))
        return route if route is not None else (404, HTML, '<h1>Not found</h1>')
    return handle


def classic() -> App:
    routes = {
        '/': page('/products', 'about', '/login', '/account', '{D}/partner', 'mailto:a@b.test', 'javascript:void(0)', '/logout'),
        '/products': page('/products/1', '/products/2', '/products/3', '/products/4', '/search?q=shoe', '/static/site.css'),
        '/products/{id}': page('/products/1/reviews', '/cart'),
        '/products/{id}/reviews': page('/products'),
        '/about': page('/team', '/contact'), '/team': page('/about'),
        '/contact': page(extra='<form action="/contact/send" method="post"><input name="email"></form>'),
        '/search': page('/products/2'), '/cart': page('/checkout'),
        '/checkout': (302, {'Location': '/login', **HTML}, ''),
        '/login': page(extra='<form action="/login" method="post"><input name="user"><input name="password"></form>'),
        '/account': (401, HTML, 'sign in'), '/static/site.css': (200, {'Content-Type': 'text/css'}, 'a{}'),
        '/logout': page(), '/robots.txt': (200, {'Content-Type': 'text/plain'}, 'User-agent: *\nDisallow: /internal/\n'),
        '/internal': (403, HTML, 'no'), '/internal/': (403, HTML, 'no'),
    }
    return App('classic', static(routes),
               {'/', '/products', '/products/{id}', '/products/{id}/reviews', '/about', '/team', '/contact', '/search',
                '/cart', '/checkout', '/login', '/account', '/internal', '/robots.txt'},
               {'/products/{id}', '/products/{id}/reviews'}, {'/logout'})


def api() -> App:
    spec = {'openapi': '3.0.0', 'paths': {
        '/api/v1/users': {'get': {}, 'post': {}}, '/api/v1/users/{user_id}': {'get': {}, 'delete': {}},
        '/api/v1/orders': {'get': {}}, '/api/v1/orders/{order_id}': {'get': {}},
        '/api/v1/health': {'get': {}}, '/api/v1/reports/export': {'post': {}}}}
    routes = {
        '/': (200, JSON, json.dumps({'service': 'shop', 'docs': '/openapi.json'})),
        '/openapi.json': (200, JSON, json.dumps(spec)),
        '/api/v1/users': (200, JSON, json.dumps([{'id': 1, 'href': '/api/v1/users/1'}, {'id': 2, 'href': '/api/v1/users/2'}])),
        '/api/v1/users/{id}': (200, JSON, json.dumps({'id': 1, 'orders': '/api/v1/orders?user=1', 'avatar': '{D}/a.png'})),
        '/api/v1/orders': (200, JSON, json.dumps({'items': [{'url': '/api/v1/orders/77'}]})),
        '/api/v1/orders/{id}': (401, JSON, '{"error":"auth"}'),
        '/api/v1/health': (200, JSON, '{"ok":true}'),
        '/api/v1/reports/export': (405, JSON, '{"error":"method"}'),
    }
    return App('api', static(routes), {'/', '/openapi.json', '/api/v1/users', '/api/v1/users/{id}', '/api/v1/orders',
               '/api/v1/orders/{id}', '/api/v1/health'}, {'/api/v1/users/{id}', '/api/v1/orders/{id}'})


def spa() -> App:
    js = ("const r=['/api/profile','/api/messages'];fetch('/api/session');"
          "fetch(\"/api/teams/\"+id);axios.get('/api/search?q=a');var v='/assets/logo.png';x='text/plain';y='//cdn.test/x';")
    routes = {
        '/': (200, HTML, '<div id=root></div><script src="/app.js"></script>'),
        '/app.js': (200, {'Content-Type': 'application/javascript'}, js),
        '/api/profile': (401, JSON, '{}'), '/api/messages': (200, JSON, '{"next":"/api/messages/5"}'),
        '/api/messages/{id}': (200, JSON, '{"id":5}'), '/api/session': (200, JSON, '{}'),
        '/api/search': (200, JSON, '{"results":["/api/teams/9"]}'), '/api/teams/{id}': (200, JSON, '{}'),
        '/api/teams': (200, JSON, '[]'),
    }
    return App('spa', static(routes), {'/', '/app.js', '/api/profile', '/api/messages', '/api/messages/{id}',
               '/api/session', '/api/search', '/api/teams/{id}'}, {'/api/messages/{id}', '/api/teams/{id}'})


def trap() -> App:
    def handle(target, n):
        path = target.split('?', 1)[0]
        if path == '/':
            return page('/calendar?month=1', '/docs', '/admin/delete?id=1', '/settings', '/s/a1b2c3d4e5f60718/home')
        if path == '/calendar':
            m = re.search(r'month=(\d+)', target)
            month = int(m.group(1)) if m else 1
            return page(f'/calendar?month={month + 1}', f'/calendar?month={month + 2}', f'/event/{month * 100}')
        if path.startswith('/event/'):
            return page(f'/event/{int(path.rsplit("/", 1)[1]) + 1}')
        if path == '/docs':
            return page('/docs/install', '/docs/api', '/docs/admin')
        if path in ('/docs/install', '/docs/api', '/docs/admin'):
            return page('/docs', '/docs/install/linux')
        if path == '/docs/install/linux':
            return page('/changelog')
        if path in ('/settings', '/changelog'):
            return page('/settings/security')
        if path == '/settings/security':
            return 403, HTML, 'no'
        if path.startswith('/s/'):
            return page(f'/s/{n:016x}/home')
        if path.startswith('/admin'):
            return page()
        return page('/')
    return App('trap', handle, {'/', '/calendar', '/event/{id}', '/docs', '/docs/install', '/docs/api', '/docs/admin',
               '/docs/install/linux', '/settings', '/settings/security', '/changelog', '/s/{id}/home'},
               {'/event/{id}', '/s/{id}/home'}, {'/admin/delete'})


def faulty() -> App:
    routes = {
        '/': page('/a', '/b', '/c', '/d', '/e'), '/a': 'reset', '/b': page('/b/1'), '/b/{id}': page(),
        '/c': 'reset', '/d': (500, HTML, 'boom <a href="/d/trace">t</a>'), '/d/trace': page(), '/e': page('/f'), '/f': page(),
    }
    return App('faulty', static(routes), {'/', '/b', '/b/{id}', '/d', '/d/trace', '/e', '/f'}, {'/b/{id}'})


APPS = [classic, api, spa, trap, faulty]
