"""Evidence-driven frontier for bounded, GET-only web surface mapping.

Pure and deterministic: the frontier is a function of the target origins and the
ordered worker receipts, so a restart rebuilds it instead of trusting saved state.
It only proposes URLs. Every proposal still passes command policy, approval, the
authorization journal and the worker. Response content is untrusted: a discovered
URL is rebuilt from a strict character set on an allowed origin or dropped, and
links whose GET plausibly changes state are left for a human.
"""
from __future__ import annotations

import hashlib
import json
import re
import shlex
from bisect import bisect_right
from dataclasses import dataclass, field
from html.parser import HTMLParser
from urllib.parse import urljoin, urlsplit

MAX_DEPTH = 6
MAX_QUEUE = 500
MAX_BODY = 100_000
MAX_HEADERS = 200
MAX_HEADER = 8_000
PER_TEMPLATE = 2
IDENTIFIER = re.compile(r'\d+|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}|[0-9a-fA-F]{12,}|(?=[^/]*\d)[A-Za-z0-9_-]{16,}')
SAFE_PATH = re.compile(r'/[A-Za-z0-9_./~-]*')
SAFE_PAIR = re.compile(r'[A-Za-z0-9_.-]{1,64}=[A-Za-z0-9_.~-]{0,128}')
STATIC = re.compile(r'\.(?:css|png|jpe?g|gif|svg|ico|webp|avif|woff2?|ttf|eot|otf|mp[34]|webm|zip|gz|tar|pdf|map)$', re.I)
PATH_STRING = re.compile(r'''["']((?:https?://[^"'`\s<>]+|/(?!/)|\./)[^"'`\s<>]*)["'](\s*\+(?!\s*["']))?''')
LITERAL_JOIN = re.compile(r'''(["'])(/(?!/)[A-Za-z0-9_./~-]*)\1\s*\+\s*(["'])([A-Za-z0-9_./~-]*)\3''')
TEMPLATE_LITERAL = re.compile(r'`([^`\s<>]{1,400})`')
EXPRESSION = re.compile(r'\$\{[^{}]*\}')
CONSTANT = re.compile(r'''(?<![\w.$])([A-Za-z_$][\w$]*)\s*=\s*["'`](/(?!/)[A-Za-z0-9_./~-]*)["'`](?!\s*\+)''')
CONCATENATED = re.compile(r'''["'](/(?!/)[A-Za-z0-9_./~-]*/)["']\s*\+\s*[\w$.\[\]()]{1,80}\s*\+\s*["'](/[A-Za-z0-9_./~-]*)["']''')
VERBS = frozenset('logout signout sign-out log-out logoff delete remove destroy drop purge erase unsubscribe subscribe '
                  'reset cancel disable enable revoke approve reject add create update save send pay buy purchase '
                  'transfer confirm activate deactivate close archive restart shutdown reboot stop start kill '
                  'grant ban unban lock unlock clear empty '
                  # French, unaccented: a path with an accent is not representable and stays for a person.
                  'supprimer supprime suppression effacer enlever retirer deconnexion deconnecter desactiver activer annuler valider '
                  'confirmer envoyer payer acheter modifier ajouter creer enregistrer sauvegarder publier archiver fermer arreter demarrer '
                  'redemarrer reinitialiser vider bloquer debloquer bannir approuver rejeter refuser accepter abonner desabonner resilier '
                  'cloturer transferer'.split())
# Strong verbs also count at the end of a compound name (user_delete.php, accountRemove) and when joined
# to their object without a separator (createdb, deleteuser), but not as ordinary words (created, removes).
STRONG = frozenset('delete remove destroy erase purge reset logout signout logoff disable deactivate cancel unsubscribe revoke shutdown '
                   'reboot supprimer effacer enlever desactiver annuler deconnexion reinitialiser'.split())
COMPOUND = re.compile(r'[-_]|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')
JOINED = re.compile(r'(?:' + '|'.join(sorted(STRONG | {'create'})) + r')(?!(?:d|s|r|rs|ds|ed|es|er|ers|ing|led|ling|ting|lation|lations|able)$)[a-z0-9]+')
HTTP_PORTS = (443, 80, 8443, 8080, 8000, 8888, 3000, 5000, 9000)
# Services that never speak HTTP; asking them wastes an approved request.
OTHER_PORTS = frozenset({21, 22, 23, 25, 53, 110, 111, 135, 139, 143, 389, 445, 465, 587, 636, 993, 995, 1433, 1521, 2049, 3306, 3389,
                         5432, 5900, 6379, 27017})
SEEDS = ('/robots.txt', '/sitemap.xml', '/openapi.json')


def template(path: str) -> str:
    out = '/'.join('{id}' if IDENTIFIER.fullmatch(part) or re.fullmatch(r'\{[^}]*\}|:\w+', part) else part
                   for part in path.split('/'))
    return out if out == '/' else out.rstrip('/')


def unsafe(path: str, query: str = '') -> bool:
    """A GET to this link plausibly changes state."""
    words = [part.rsplit('.', 1)[0] for part in path.split('/') if part]
    # An action verb as a query key or value: ?delete=1, ?action=deleteUser
    words += [word for pair in query.split('&') for word in pair.split('=')]
    for word in words:
        pieces = [piece.lower() for piece in COMPOUND.split(word) if piece]
        if (word.lower() in VERBS or pieces and (pieces[0] in VERBS or pieces[-1] in STRONG)
                or any(JOINED.fullmatch(piece) for piece in pieces)):
            return True
    return False


@dataclass(frozen=True)
class Response:
    status: int
    headers: dict[str, list[str]]
    body: str

    @property
    def kind(self) -> str:
        media = (self.headers.get('content-type') or [''])[-1].split(';')[0].strip().lower()
        if 'json' in media:
            return 'json'
        if 'javascript' in media or 'ecmascript' in media:
            return 'js'
        if 'html' in media:
            return 'html'
        if 'xml' in media:
            return 'xml'
        if media.startswith('text/'):
            return 'text'
        if media:
            return 'binary'
        start = self.body.lstrip()[:1]
        return 'json' if start in {'{', '['} else 'html' if start == '<' else 'text'


def parse_response(stdout: str) -> Response | None:
    """Parse `curl -i` output; interim 1xx heads are skipped. None means unusable evidence."""
    text = re.sub(r'\nARIA_HTTP_STATUS:\d{3}\n?\Z', '', stdout)
    while True:
        head, separator, rest = text.partition('\r\n\r\n')
        if not separator:
            head, separator, rest = text.partition('\n\n')
        lines = head.replace('\r\n', '\n').split('\n')
        match = re.fullmatch(r'HTTP/[0-9.]+ (\d{3})(?: .*)?', lines[0])
        if not match:
            return None
        if match.group(1).startswith('1'):
            text = rest
            continue
        headers: dict[str, list[str]] = {}
        for line in lines[1:MAX_HEADERS]:
            name, colon, value = line.partition(':')
            if colon:
                headers.setdefault(name.strip().lower()[:100], []).append(value.strip()[:MAX_HEADER])
        return Response(int(match.group(1)), headers, rest[:MAX_BODY])


class _Links(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: list[str] = []
        self.forms: list[dict] = []
        self.scripts: list[str] = []
        self.base = ''
        self.script_sources: list[str] = []
        self._script = False

    def handle_starttag(self, tag, attrs):
        values = {key: value for key, value in attrs if value}
        if tag == 'base' and values.get('href') and not self.base:
            self.base = values['href']
            return
        for name in ('href', 'src', 'data-url', 'data-href', 'data-src'):
            if name in values:
                self.links.append(values[name])
        if tag == 'meta' and 'refresh' in values.get('http-equiv', '').lower():
            match = re.search(r'url\s*=\s*["\']?([^"\';]+)', values.get('content', ''), re.I)
            if match:
                self.links.append(match.group(1).strip())
        if tag == 'form':
            self.forms.append({'action': values.get('action', ''), 'method': values.get('method', 'get').lower()[:8], 'fields': []})
        if tag in {'input', 'select', 'textarea'} and self.forms and values.get('name'):
            self.forms[-1]['fields'].append(values['name'][:64])
        self._script = tag == 'script' and 'src' not in values
        if tag == 'script' and 'src' in values:
            self.script_sources.append(values['src'])

    def handle_endtag(self, tag):
        if tag == 'script':
            self._script = False

    def handle_data(self, data):
        if self._script:
            self.scripts.append(data)

    def handle_comment(self, data):
        self.links.extend(re.findall(r'(?:href|src|action)\s*=\s*["\']([^"\']+)', data)[:50])


@dataclass
class Extraction:
    links: list[str] = field(default_factory=list)       # requestable references
    declared: list[str] = field(default_factory=list)    # known routes without a concrete value
    forms: list[dict] = field(default_factory=list)
    scripts: list[str] = field(default_factory=list)
    base: str = ''


def _strings(text: str, out: Extraction) -> None:
    for _ in range(4):  # "/deep/" + "path" is one literal
        joined_text = LITERAL_JOIN.sub(lambda m: f'{m.group(1)}{m.group(2)}{m.group(4)}{m.group(1)}', text)
        if joined_text == text:
            break
        text = joined_text
    # A name bound to two different paths (common in minified code) resolves to neither.
    bound: dict[str, set[str]] = {}
    for match in CONSTANT.finditer(text):
        bound.setdefault(match.group(1), set()).add(match.group(2))
    constants = {name: next(iter(values)) for name, values in bound.items() if len(values) == 1}
    for match in TEMPLATE_LITERAL.finditer(text):
        value = match.group(1)
        lead = re.match(r'\$\{\s*([\w$]+)\s*\}', value)
        if lead and lead.group(1) in constants:
            value = constants[lead.group(1)].rstrip('/') + value[lead.end():]
        value = value.split('?', 1)[0].split('#', 1)[0]
        if not re.match(r'/(?!/)', value):
            continue
        # Only an expression that fills a whole path segment is a parameter.
        segments = ['{id}' if EXPRESSION.fullmatch(part) else part for part in value.split('/')]
        if any('$' in part or '{' in part and part != '{id}' for part in segments):
            continue
        (out.declared if '{id}' in segments else out.links).append('/'.join(segments))
    starts: list[int] = []
    ends: list[int] = []
    for match in CONCATENATED.finditer(text):
        out.declared.append(match.group(1) + '{id}' + match.group(2))
        starts.append(match.start())
        ends.append(match.end())
    for match in PATH_STRING.finditer(text):
        value, joined = match.group(1), match.group(2)
        position = bisect_right(starts, match.start()) - 1  # spans are ordered and disjoint
        if position >= 0 and match.start() < ends[position]:
            continue
        if joined:  # "/api/teams/" + id
            if value.endswith('/'):
                out.declared.append(value + '{id}')
        elif '/:' in value or re.search(r'/\{[^}]*\}', value):
            out.declared.append(value)
        else:
            out.links.append(value)


def _walk(value, out: Extraction, depth: int = 0) -> None:
    if depth > 20:
        return
    if isinstance(value, dict):
        paths = value.get('paths') if ('openapi' in value or 'swagger' in value) else None
        if isinstance(paths, dict):
            for path, operations in paths.items():
                if not isinstance(path, str):
                    continue
                gettable = isinstance(operations, dict) and 'get' in operations
                (out.links if gettable and '{' not in path else out.declared).append(path)
        for key, item in value.items():
            if key != 'paths' or paths is None:
                _walk(item, out, depth + 1)
    elif isinstance(value, list):
        for item in value[:500]:
            _walk(item, out, depth + 1)
    elif isinstance(value, str) and re.match(r'https?://|/(?!/)', value) and not re.search(r'\s', value):
        concrete = re.sub(r'\{[?&#;][^}]*\}', '', value)  # RFC 6570 optional query
        (out.declared if '{' in concrete else out.links).append(concrete)


def extract(response: Response) -> Extraction:
    out = Extraction()
    for name in ('location', 'content-location'):
        out.links.extend(response.headers.get(name, []))
    for value in response.headers.get('link', []):
        out.links.extend(re.findall(r'<([^<>\s]{1,2000})>', value))  # no '<' inside, so one pass is enough
    kind, body = response.kind, response.body
    if kind == 'html':
        parser = _Links()
        try:
            parser.feed(body)
        except (AssertionError, ValueError):
            pass  # malformed markup: keep what was parsed before it
        out.links.extend(parser.links)
        out.forms, out.base, out.scripts = parser.forms, parser.base, parser.script_sources
        out.links.extend(form['action'] for form in parser.forms if form['method'] == 'get' and form['action'])
        for script in parser.scripts:
            _strings(script, out)
    elif kind == 'json':
        try:
            _walk(json.loads(body), out)
        except (ValueError, RecursionError):
            _strings(body, out)  # truncated document
    elif kind == 'js':
        _strings(body, out)
    elif kind == 'xml':
        out.links.extend(item.strip() for item in re.findall(r'<loc>([^<]+)</loc>', body))
    elif kind == 'text':
        for match in re.finditer(r'(?im)^(?:dis)?allow:\s*(/[^\s*$#]*)|^sitemap:\s*(\S+)', body):
            out.links.append(match.group(1) or match.group(2))
    return out


@dataclass
class Candidate:
    url: str
    key: str
    template: str
    source: str
    index: int
    seed: bool = False


class Frontier:
    def __init__(self, starts: list[str]) -> None:
        starts = list(dict.fromkeys(starts))
        self.origins = list(dict.fromkeys(origin for url in starts if (origin := self._origin(url))))
        self.queue: dict[str, Candidate] = {}
        self.settled: dict[str, str] = {}          # key -> done | failed | denied
        self.skipped: dict[str, str] = {}
        self.skip_sources: dict[str, str] = {}
        self.endpoints: dict[str, dict] = {}
        self.known: dict[str, None] = {}
        self.forms: list[dict] = []
        self.actions: dict[tuple[str, str], dict] = {}   # non-GET operations: recorded, never sent
        self.responses: dict[str, tuple[str, Response]] = {}
        self.signals: dict[str, dict] = {}                # page key -> interpreted once per response
        # Controlled confirmation of candidates: (role, url) -> (receipt, response).
        self.confirmations: dict[tuple[str, str], tuple[str, Response | None]] = {}
        self.unconfirmable: set[tuple[str, str]] = set()
        self.pending: list[tuple[str, str]] = []
        self.version = 0
        self._surface: tuple[tuple, dict] | None = None
        self.facts: dict[str, dict] = {}                  # receipt -> typed observation for reasoning
        self.pages: dict[str, tuple[str, set[str]]] = {}  # page key -> (url, script keys)
        self.rendered: dict[str, set[str]] = {}           # page key -> keys it wanted but had no receipt for
        self.browser: dict = {}
        self.bodies: set[str] = set()
        self.counts: dict[str, int] = {}
        self.parents: dict[str, int] = {}
        self.external: set[str] = set()
        self.unreliable: set[str] = set()          # failed in an earlier run: retried last
        self.absent: set[str] = set()              # a receipt contradicted the reference
        self.observed: set[str] = set()            # a rendered page really tried to request it
        self.yields: dict[str, list[int]] = {}     # source -> [existing, missing] references
        self.prior_receipts = 0
        self.truncated = False
        self._settling: Candidate | None = None
        self._index = 0
        for url in starts:
            self._offer(url, 'start')
        for origin in self.origins:
            for path in SEEDS:
                self._offer(origin + path, 'seed', seed=True)

    # Discovery ------------------------------------------------------------
    def _origin(self, url: str) -> str | None:
        try:
            parts = urlsplit(url)
            if parts.scheme not in {'http', 'https'} or parts.username or parts.password or not parts.hostname:
                return None
            port = parts.port or (443 if parts.scheme == 'https' else 80)
        except ValueError:
            return None
        host = f'[{parts.hostname}]' if ':' in parts.hostname else parts.hostname
        default = port == (443 if parts.scheme == 'https' else 80)
        return f'{parts.scheme}://{host}' + ('' if default else f':{port}')

    def _skip(self, label: str, reason: str, source: str = '') -> None:
        if len(self.skipped) < 200 and label[:300] not in self.skipped:
            self.skipped[label[:300]] = reason
            self.skip_sources[label[:300]] = source

    def _offer(self, url: str, source: str, *, seed: bool = False) -> None:
        origin = self._origin(url)
        if origin not in self.origins:
            if origin and len(self.external) < 100:
                self.external.add(origin[:200])
            return
        parts = urlsplit(url)
        path, query = parts.path or '/', parts.query
        if not SAFE_PATH.fullmatch(path) or '//' in path or any(p in {'.', '..'} for p in path.split('/')):
            self._skip(path, 'unrepresentable_path')
            return
        segments = [part for part in path.split('/') if part]
        if len(segments) > MAX_DEPTH or any(segments.count(part) > 2 for part in segments):
            self._skip(path, 'depth_or_repetition')
            return
        if not seed and template(path) not in self.absent:
            self.known.setdefault(template(path))
        if unsafe(path, query):
            # The query only matters for the decision; parameter values are not retained.
            label = path + ('?' + ','.join(sorted({pair.split('=', 1)[0] for pair in query.split('&') if pair})) if query else '')
            self._skip(label, 'possible_state_change', source)
            return
        if STATIC.search(path):
            return
        pairs = sorted(pair for pair in query.split('&') if pair)
        names = [pair.split('=', 1)[0] for pair in pairs]
        if pairs:
            # Command policy forbids '&', so one representative pair is requested and all names are recorded.
            usable = [pair for pair in pairs if SAFE_PAIR.fullmatch(pair)]
            if not usable:
                self._skip(path + '?' + ','.join(names), 'unrepresentable_query')
                return
            url = origin + path + '?' + usable[0]
        else:
            url = origin + path
        shape = origin + template(path) + ('?' + ','.join(names) if names else '')
        key = origin + (path.rstrip('/') or '/') + ('?' + url.split('?', 1)[1] if pairs else '')
        if key in self.queue or key in self.settled:
            return
        waiting = sum(item.template == shape for item in self.queue.values())
        if waiting + self.counts.get(shape, 0) >= PER_TEMPLATE:
            self._skip(shape, 'template_sampled')
            return
        if len(self.queue) >= MAX_QUEUE:
            self.truncated = True
            return
        self._index += 1
        self.queue[key] = Candidate(url, key, shape, source, self._index, seed)

    # Receipts ---------------------------------------------------------------
    def key_for(self, url: str) -> str | None:
        origin = self._origin(url)
        if origin not in self.origins:
            return None
        parts = urlsplit(url)
        return origin + ((parts.path or '/').rstrip('/') or '/') + ('?' + parts.query if parts.query else '')

    def _settle(self, url: str, outcome: str) -> str | None:
        key = self.key_for(url)
        if key is None:
            return None
        candidate = self._settling = self.queue.pop(key, None)
        self.settled[key] = outcome
        path = urlsplit(url).path or '/'
        shape = candidate.template if candidate else self._origin(url) + template(path)  # type: ignore[operator]
        self.counts[shape] = self.counts.get(shape, 0) + 1
        parent = path.rsplit('/', 1)[0]
        self.parents[parent] = self.parents.get(parent, 0) + 1
        return key

    def record(self, url: str, job_id: str, response: Response | None) -> None:
        """Absorb one verified receipt."""
        self.version += 1
        if self._settle(url, 'done') is None or response is None:
            return
        parts = urlsplit(url)
        name = template(parts.path or '/')
        entry = self.endpoints.setdefault(self._origin(url) + name, {  # type: ignore[operator]
            'path': name, 'statuses': [], 'parameters': [], 'job_ids': [], 'kind': response.kind})
        if response.status not in entry['statuses']:
            entry['statuses'].append(response.status)
        if parts.query and parts.query.split('=', 1)[0] not in entry['parameters']:
            entry['parameters'].append(parts.query.split('=', 1)[0])
        entry['job_ids'].append(job_id)
        self.facts[job_id] = {'kind': 'http_response', 'locator': url, 'summary': f'HTTP {response.status} {response.kind}'}
        digest = hashlib.sha256(response.body.encode()).hexdigest()
        missing = response.status in {404, 410}
        if self._settling is not None:
            # A catch-all shell that repeats a body says no more about the source than a 404.
            repeated = response.status == 200 and digest in self.bodies and bool(response.body)
            self.yields.setdefault(self._settling.source, [0, 0])[1 if missing or repeated else 0] += 1
        if not missing:
            self.absent.discard(name)
            self.known.setdefault(name)
        elif '{id}' not in name and set(entry['statuses']) <= {404, 410}:
            # Contradicted by a receipt. A missing object never disproves its {id} route.
            self.absent.add(name)
            self.known.pop(name, None)
        found = extract(response)
        base = urljoin(url, found.base) if found.base else url
        page_key = self.key_for(url)
        if len(self.responses) >= 200 and page_key not in self.responses:
            self.truncated = True
        elif response.kind != 'binary' and not missing and page_key:
            self.responses[page_key] = (url, response)
            self.signals.pop(page_key, None)
            if response.kind == 'html' and response.status == 200 and re.search(r'<(?:script|form|button)\b', response.body, re.I):
                scripts = set()
                for raw in found.scripts[:50]:
                    try:
                        key = self.key_for(urljoin(base, raw.strip()).split('#', 1)[0])
                    except ValueError:
                        key = None
                    if key is not None:
                        scripts.add(key)
                self.pages[page_key] = (url, scripts)
        # An identical page (soft 404, catch-all shell) adds links once only; headers still count.
        links = found.links if digest not in self.bodies else (response.headers.get('location') or [])
        self.bodies.add(digest)
        for raw in links[:500]:
            try:
                self._offer(urljoin(base, raw.strip()).split('#', 1)[0], job_id)
            except ValueError:
                continue
        for raw in found.declared[:500]:
            try:
                path = urlsplit(urljoin(self._origin(url) + '/', raw)).path  # type: ignore[operator]
            except ValueError:
                continue
            shape = template(path)
            if (re.fullmatch(r'/[A-Za-z0-9_./{}~-]*', shape) and len(self.known) < MAX_QUEUE
                    and shape not in self.absent):
                self.known.setdefault(shape)
        for form in found.forms:
            if form['method'] not in {'get', 'dialog'}:
                try:
                    self._action('POST', urljoin(base, form['action'] or url), form['fields'], job_id)
                except ValueError:
                    pass
            if len(self.forms) < 100:
                self.forms.append({'page': name, 'method': form['method'], 'action': form['action'][:200],
                                   'fields': form['fields'][:30], 'job_id': job_id})

    def fail(self, url: str, outcome: str = 'failed') -> None:
        self.version += 1
        self._settle(url, outcome)
        origin = self._origin(url)
        if outcome == 'failed' and not any(key.startswith(f'{origin}/') and value == 'done' for key, value in self.settled.items()):
            # Nothing on this origin ever answered: do not spend requests on its well-known files.
            for key in [key for key, item in self.queue.items() if item.seed and self._origin(item.url) == origin]:
                del self.queue[key]
                self._skip(key, 'origin_unreachable')

    def _action(self, method: str, url: str, fields: list[str], source: str) -> None:
        """Record a state-changing operation the application offers. It is never requested."""
        if self._origin(url) not in self.origins or len(self.actions) >= 200:
            return
        path = template(urlsplit(url).path or '/')
        if re.fullmatch(r'/[A-Za-z0-9_./{}~-]*', path):
            entry = self.actions.setdefault((method, path), {'method': method, 'path': path, 'fields': [], 'source': source})
            entry['fields'] = sorted({*entry['fields'], *fields})[:30]
            self.known.setdefault(path)
            self.observed.add(path)

    def render_order(self, pages: list[str]) -> list[str]:
        """Captured responses a rendering may need: the pages and their scripts first."""
        first: list[str] = []
        for page in pages:
            key = self.key_for(page)
            if key in self.pages:
                first += [key, *sorted(self.pages[key][1])]
        return [key for key in dict.fromkeys([*first, *self.responses]) if key in self.responses]

    def renderable(self) -> list[str]:
        """Captured pages whose scripts are settled and whose rendering could still reveal something."""
        result = []
        for key, (url, scripts) in self.pages.items():
            if any(script in self.queue for script in scripts):
                continue  # render once its scripts have been requested
            wanted = self.rendered.get(key)
            if wanted is None or any(item in self.responses for item in wanted):
                result.append(url)
        return result

    def observe(self, page: str, attempts: list[dict]) -> int:
        """Absorb what an offline rendering of a captured page tried to request."""
        self.version += 1
        before, wanted = len(self.queue) + len(self.actions), set()
        for attempt in attempts:
            url = attempt['url'].split('#', 1)[0]
            key = self.key_for(url)
            if attempt['method'] in {'GET', 'HEAD'}:
                if key is not None and not attempt['answered']:
                    wanted.add(key)
                if key is not None and attempt['kind'] not in {'link', 'form'}:
                    self.observed.add(template(urlsplit(url).path or '/'))
                self._offer(url, 'browser')
            elif attempt['method'] != 'WEBSOCKET':
                self._action(attempt['method'], url, attempt['fields'], 'browser')
        page_key = self.key_for(page)
        if page_key is not None:
            self.rendered[page_key] = wanted
        return len(self.queue) + len(self.actions) - before

    def failed_before(self, url: str) -> None:
        key = self.key_for(url)
        if key is not None:
            self.unreliable.add(key)

    def record_confirmation(self, role: str, url: str, job_id: str, response: Response | None) -> None:
        """Absorb a repeated or control request. It never extends the map."""
        self.version += 1
        if self._origin(url) in self.origins:
            self.confirmations[(role, url)] = (job_id, response)
            if response is not None:
                self.facts[job_id] = {'kind': f'http_{role}', 'locator': url, 'summary': f'HTTP {response.status} {response.kind}'}

    # Selection ----------------------------------------------------------------
    def _score(self, item: Candidate) -> tuple[float, int]:
        path = urlsplit(item.url).path or '/'
        score = float(len([part for part in path.split('/') if part]))
        score += 6.0 * self.counts.get(item.template, 0)                        # another instance of a known shape
        score += 0.75 * self.parents.get(path.rsplit('/', 1)[0], 0)             # sibling saturation
        if item.seed:
            score += 1.0 if path.endswith('/openapi.json') else 2.5             # a published contract is dense
        existing, misses = self.yields.get(item.source, (0, 0))
        if not item.seed:
            score += 4.0 * misses / (existing + misses + 2)                     # this source keeps guessing wrong
        score += 8.0 if item.key in self.unreliable else 0.0
        if re.search(r'/(?:api|v\d+|graphql|rest)(?:/|$)', path) or path.endswith('.js'):
            score -= 1.0                                                        # denser in further routes
        return score, item.index

    def ranked(self) -> list[Candidate]:
        return sorted(self.queue.values(), key=self._score)

    @property
    def exhausted(self) -> bool:
        return not self.queue

    @property
    def complete(self) -> bool:
        """Nothing is left to request and no candidate still waits for its control."""
        return not self.queue and not self.pending

    def surface(self) -> dict:
        version = (self.version, self.prior_receipts, tuple(sorted(self.browser.items())))
        if self._surface is None or self._surface[0] != version:
            self._surface = (version, self._build_surface())
        return self._surface[1]

    def _build_surface(self) -> dict:
        outcomes = list(self.settled.values())
        confirmed = {entry['path'] for entry in self.endpoints.values()
                     if not set(entry['statuses']) <= {404, 410}} | self.observed
        # A reference nobody confirmed that is the tail of a confirmed route is most likely a
        # fragment of it ("/users/{id}" below a base URL). It stays visible, but not as a route.
        fragments = [path for path in self.known if path not in confirmed and path.count('/') >= 1
                     and any(route != path and route.endswith(path) for route in confirmed)]
        templates = [path for path in self.known if path not in fragments]
        controlled = sorted({entry['path'] for entry in self.endpoints.values()
                             if {401, 403} & set(entry['statuses'])})
        return {
            'endpoints': sorted(self.endpoints.values(), key=lambda entry: entry['path'])[:200],
            'known': templates[:300],
            'likely_fragments': fragments[:100],
            'object_references': sorted(path for path in templates if '{id}' in path)[:100],
            'access_controlled': controlled[:100],
            # Referenced somewhere but a GET receipt said 404: may still exist for another method.
            'absent_on_get': sorted(self.absent)[:100],
            'forms': self.forms[:50],
            'actions': sorted(self.actions.values(), key=lambda item: (item['path'], item['method']))[:200],
            'browser': self.browser,
            'requested': outcomes.count('done'), 'failed': outcomes.count('failed'),
            'denied': outcomes.count('denied'), 'pending': len(self.queue),
            'prior_receipts': self.prior_receipts,
            'skipped': [{'target': key, 'reason': value} for key, value in list(self.skipped.items())[:100]],
            'external_origins': sorted(self.external)[:50],
            'queue_truncated': self.truncated,
            'verification': 'unverified_surface_map',
        }


def starts_for(target: str, scope: dict) -> list[str]:
    """Start URLs the engagement explicitly names; each is still checked by command policy."""
    policy = scope.get('program_policy')
    if '://' in target:
        parts = urlsplit(target)
        host = f'[{parts.hostname}]' if parts.hostname and ':' in parts.hostname else parts.hostname
        wanted = [(parts.scheme, host, parts.port or (443 if parts.scheme == 'https' else 80), parts.path or '/')]
    elif policy:
        from orchestrator.program_scope import host_matches
        host = target.lower().rstrip('.')
        wanted = [(scheme, host, port, asset['path']) for asset in policy['rules']['assets']
                  if host_matches(host, asset['host']) for scheme in asset['schemes'] for port in asset['ports']]
    else:
        host = f'[{target}]' if target.count(':') > 1 else target
        ports = scope.get('ports') or [80, 443]
        ports = [port for port in ports if port not in OTHER_PORTS] or ports
        ports = sorted(ports, key=lambda port: (HTTP_PORTS.index(port) if port in HTTP_PORTS else len(HTTP_PORTS), ports.index(port)))
        wanted = [(scheme, host, port, '/') for port in ports
                  for scheme in (['https'] if port in {443, 8443} else ['http'])]
    result = []
    for scheme, host, port, path in wanted[:8]:
        if host and scheme in {'http', 'https'}:
            result.append(f'{scheme}://{host}' + ('' if port == (443 if scheme == 'https' else 80) else f':{port}') + path)
    return result


# The time limit also marks why a request was made, so a receipt's role is part of its approved command.
ROLES = {'map': '10', 'repeat': '9', 'control': '8'}


def command_for(url: str, role: str = 'map') -> str:
    # Same canonical quoting as the command policy, so digests agree.
    return shlex.join(['curl', '-s', '-S', '-i', '-m', ROLES[role], url])


def role_of(command: str, url: str) -> str | None:
    """Why ARIA made this request; None when a person replaced the command."""
    return next((role for role in ROLES if command == command_for(url, role)), None)
