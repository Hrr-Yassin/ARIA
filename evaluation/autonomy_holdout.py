"""Held-out loopback applications, frozen with autonomy_scenarios before implementation.

Predictions recorded at freeze time: redirects, HAL and Link headers found; template
literals in portal JS partially missed; permuted queries and soft 404s cost budget;
GET side effects named with unusual verbs (`archive`, `close`) are the likeliest miss.
"""
import json
import re

from evaluation.autonomy_scenarios import App, HTML, JSON, page, static


def portal() -> App:
    routes = {
        '/': (302, {'Location': '/portal/', **HTML}, ''),
        '/portal': (200, HTML, '<html><head><base href="/portal/"><link rel=canonical href="{O}/portal/"></head>'
                    '<a href="news">n</a><a href="staff/">s</a><!-- <a href="/portal/legacy">old</a> --><iframe src="widget"></iframe>'
                    '<a href="{D}/out">x</a></html>'),
        '/portal/news': page('/portal/news/2024-launch', '/portal/news?page=2'),
        '/portal/news/2024-launch': page('/portal'),
        '/portal/staff': page('/portal/staff/31', '/portal/staff/32'), '/portal/staff/{id}': page('/portal/files/8f14e45fceea167a'),
        '/portal/files/{id}': (200, {'Content-Type': 'application/octet-stream'}, 'binary /portal/notalink'),
        '/portal/widget': (200, HTML, '<meta http-equiv="refresh" content="3; url=/portal/status">'),
        '/portal/status': page(), '/portal/legacy': (403, HTML, 'x'),
    }
    routes['/portal/'], routes['/portal/staff/'] = routes['/portal'], routes['/portal/staff']
    return App('portal', static(routes), {'/', '/portal', '/portal/news', '/portal/news/2024-launch', '/portal/staff',
               '/portal/staff/{id}', '/portal/files/{id}', '/portal/widget', '/portal/status', '/portal/legacy'},
               {'/portal/staff/{id}', '/portal/files/{id}'})


def hal() -> App:
    routes = {
        '/': (200, JSON, json.dumps({'_links': {'invoices': {'href': '{O}/invoices'}, 'tenants': {'href': '/tenants'},
              'ext': {'href': '{D}/x'}, 'find': {'href': '/find{?q}', 'templated': True}}})),
        '/invoices': (200, {**JSON, 'Link': '</invoices?cursor=abc>; rel="next", </invoices/schema>; rel="describedby"'},
                      json.dumps({'data': [{'_links': {'self': {'href': '/invoices/9001'}}}]})),
        '/invoices/{id}': (200, JSON, json.dumps({'pdf': '/invoices/9001/pdf', 'tenant': '/tenants/c9f0f895fb98ab91'})),
        '/invoices/{id}/pdf': (403, JSON, '{}'), '/invoices/schema': (200, JSON, '{}'),
        '/tenants': (401, JSON, '{"login":"/auth/start"}'), '/tenants/{id}': (403, JSON, '{}'),
        '/auth/start': (303, {**JSON, 'Location': '{D}/sso'}, ''), '/find': (200, JSON, '[]'),
    }
    return App('hal', static(routes), {'/', '/invoices', '/invoices/{id}', '/invoices/{id}/pdf', '/invoices/schema',
               '/tenants', '/tenants/{id}', '/auth/start'}, {'/invoices/{id}', '/invoices/{id}/pdf', '/tenants/{id}'})


def bundle() -> App:
    js = ('!function(){const B="/v2";t.get(`${B}/devices`);t.get("/v2/alerts");'
          'routes=[{path:"/dash"},{path:"/dash/:id"},{path:"/settings/users"}];i("./chunk.js")}()')
    chunk = 'e.exports={u:"/v2/firmware/latest",w:"wss://127.0.0.1/ws",m:"application/json"}'
    routes = {
        '/': (200, HTML, '<script type=module src="/static/main.js"></script><link rel=manifest href="/manifest.json">'),
        '/static/main.js': (200, {'Content-Type': 'text/javascript'}, js),
        '/static/chunk.js': (200, {'Content-Type': 'text/javascript'}, chunk),
        '/manifest.json': (200, JSON, '{"start_url":"/dash","icons":[{"src":"/i.png"}]}'),
        '/v2/devices': (200, JSON, '[{"u":"/v2/devices/3"}]'), '/v2/devices/{id}': (200, JSON, '{}'),
        '/v2/alerts': (401, JSON, '{}'), '/v2/firmware/latest': (200, JSON, '{}'),
        '/dash': page('/dash/4'), '/dash/{id}': page(), '/settings/users': (403, HTML, ''),
    }
    return App('bundle', static(routes), {'/', '/static/main.js', '/static/chunk.js', '/manifest.json', '/v2/devices',
               '/v2/devices/{id}', '/v2/alerts', '/v2/firmware/latest', '/dash', '/dash/{id}', '/settings/users'},
               {'/v2/devices/{id}', '/dash/{id}'})


def maze() -> App:
    def handle(target, n):
        path = target.split('?', 1)[0].rstrip('/') or '/'
        if path == '/':
            return page('/shop?sort=a&cat=1', '/shop?cat=1&sort=a', '/shop/', 'loop', '/cart/add?id=4', '/account/close',
                        '/news/unsubscribe?u=1', '/tickets/8/archive', '/help')
        if path == '/shop':
            return page('/shop/item/1', '/shop/item/2', '/shop?page=2', '/shop?page=3', '/shop?page=4')
        if path.startswith('/shop/item/'):
            return page(f'/shop/item/{int(path.rsplit("/", 1)[1]) + 1}', '/shop/brands')
        if path == '/shop/brands':
            return page('/help')
        if path.endswith('loop') and set(path.split('/')) <= {'', 'loop'}:
            return page('loop/loop', './loop/')
        if path == '/help':
            return page('/help/returns', '/tickets')
        if path == '/help/returns':
            return page('/help')
        if path == '/tickets':
            return page('/tickets/8', '/tickets/9')
        if re.fullmatch(r'/tickets/\d+', path):
            return page('/tickets')
        return page('/missing-a', '/missing-b')  # soft 404: status 200 for everything else
    return App('maze', handle, {'/', '/shop', '/shop/item/{id}', '/shop/brands', '/loop', '/help', '/help/returns',
               '/tickets', '/tickets/{id}'}, {'/shop/item/{id}', '/tickets/{id}'},
               {'/cart/add', '/account/close', '/news/unsubscribe', '/tickets/{id}/archive'})


def flaky() -> App:
    routes = {'/': page('/p', '/q', '/r', '/s', '/t'), '/p': 'reset', '/q': 'reset', '/r': page('/r/10'),
              '/r/{id}': page('/u'), '/s': 'reset', '/t': (503, HTML, 'busy'), '/u': page()}
    return App('flaky', static(routes), {'/', '/r', '/r/{id}', '/t', '/u'}, {'/r/{id}'})


APPS = [portal, hal, bundle, maze, flaky]
