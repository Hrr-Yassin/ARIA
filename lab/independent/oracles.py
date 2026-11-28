"""Independent proof that a documented issue is present on this instance. Imports nothing from ARIA.

Runs inside the application's network namespace:  python3 -I oracles.py APP ORIGIN
Each oracle issues plain GET requests and applies the same test to a path that should not
exist. An oracle that also accepts the control is broken and proves nothing. Values are
never printed.
"""
import json
import re
import sys
import urllib.error
import urllib.request


def get(url, limit=3_000_000):
    request = urllib.request.Request(url, headers={'User-Agent': 'independent-oracle', 'Accept': '*/*'})
    try:
        with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(request, timeout=15) as answer:
            return answer.status, answer.read(limit).decode('utf-8', 'replace')
    except urllib.error.HTTPError as error:
        return error.code, error.read(limit).decode('utf-8', 'replace')
    except (urllib.error.URLError, OSError, ValueError):
        return 0, ''


def user_passwords(status, body):
    try:
        users = json.loads(body).get('users')
    except (ValueError, AttributeError):
        return False
    return status == 200 and isinstance(users, list) and bool(users) and all(isinstance(u, dict) and u.get('password') and u.get('email') for u in users)


def scripts(origin):
    _, page = get(origin + '/')
    return [name for name in re.findall(r'src="([^"]+\.js)"', page) if '://' not in name]


ORACLES = {
    'vampi': {'Excessive Data Exposure through debug endpoint': ('/users/v1/_debug', '/users/v1/_aria-absent', user_passwords)},
    'juice-shop': {
        'directoryListingChallenge': ('/ftp', '/ftp-aria-absent', lambda s, b: s == 200 and 'acquisitions.md' in b),
        'accessLogDisclosureChallenge': ('/support/logs', '/support/aria-absent', lambda s, b: s == 200 and bool(re.search(r'access\.log', b))),
        'exposedMetricsChallenge': ('/metrics', '/metrics-aria-absent', lambda s, b: s == 200 and 'process_cpu' in b),
        'errorHandlingChallenge': ('/rest/aria-oracle-unknown', '/', lambda s, b: s >= 500 and bool(re.search(r'Unexpected path|\bat .+\.[jt]s:\d+', b))),
        'retrieveBlueprintChallenge': ('/assets/public/images/products/JuiceShop.stl', '/assets/public/images/products/aria-absent.stl',
                                       lambda s, b: s == 200 and ('solid' in b[:200] or len(b) > 50_000) and '<html' not in b[:500].lower()),
    },
    'dvwa': {},
}


def run(app, origin):
    family = app.split('-control')[0]
    result = {}
    for name, (path, control, test) in ORACLES[family].items():
        present, trivial = test(*get(origin + path)), test(*get(origin + control))
        result[name] = {'demonstrated': bool(present and not trivial), 'control_also_passes': bool(trivial), 'path': path}
    if family == 'juice-shop':
        bodies = [get(origin + ('' if name.startswith('/') else '/') + name)[1] for name in scripts(origin)[:12]]
        result['exposedCredentialsChallenge'] = {'demonstrated': any('testing@juice-sh.op' in body for body in bodies), 'control_also_passes': False, 'path': 'bundled scripts'}
        result['misplacedIacFiles'] = {'demonstrated': False, 'control_also_passes': False, 'path': 'location not published; not verifiable'}
    return result


if __name__ == '__main__':
    print(json.dumps(run(sys.argv[1], sys.argv[2])))
