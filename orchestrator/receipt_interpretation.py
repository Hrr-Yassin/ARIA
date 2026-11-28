"""Candidate observations from verified anonymous mapping receipts.

Deterministic and passive: it reads what the application already answered and proposes
what a tester should confirm. A candidate cites its receipts, names the innocent
explanation, says how to confirm or refute it, and is never a verified finding.
Response values are never emitted, only categories, value kinds and locators.
"""
from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass
from urllib.parse import urlsplit

from orchestrator.investigation_frontier import IDENTIFIER, Frontier, Response, template

MAX_CANDIDATES = 40
MAX_CONFIRMED = 6
# Repeating these requests is harmless. Secrets are not downloaded twice, cookies and cross-origin
# rules need a session, and a state-changing link is never requested.
CONFIRMABLE = frozenset({'anonymous_data_access', 'administrative_interface', 'directory_listing', 'error_disclosure'})
CONTROLLED = CONFIRMABLE - {'error_disclosure'}
REJECTED_OUTCOMES = frozenset({'not_reproduced', 'generic_response'})
ROLE_ADDRESS = re.compile(r'(?:support|info|contact|sales|hello|help|press|no-?reply|admin|office|team|marketing|billing|jobs|'
                          r'careers|privacy|legal|security|webmaster|service|feedback|abuse|partners?)@', re.I)
EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+')
PERSONAL = {kind: frozenset(names.split()) for kind, names in {
    'email': 'email mail emailaddress useremail primaryemail personalemail',
    'phone': 'phone mobile telephone phonenumber mobilephone mobilenumber cell',
    'postal address': 'address street streetaddress homeaddress postaladdress addressline',
    'birth date': 'dateofbirth dob birthdate birthday',
    'person name': 'firstname lastname fullname surname familyname givenname',
    'government identifier': 'ssn socialsecuritynumber nationalid nationalidnumber passport passportnumber taxid',
    'financial data': 'iban cardnumber creditcard creditcardnumber salary bankaccount accountnumber',
    'health data': 'diagnosis medicalrecord bloodtype',
}.items()}
SENSITIVE = frozenset({'birth date', 'government identifier', 'financial data', 'health data'})
SECRET_KEYS = frozenset('password passwd secret clientsecret apikey apisecret privatekey accesstoken refreshtoken secretkey'.split())
PLACEHOLDER = re.compile(r'change-?me|example|your[-_ ]|placeholder|dummy|sample|redacted|xxxx|\*{3,}|•{3,}|<[^<>]{1,40}>', re.I)
SECRETS = [
    ('private key', re.compile(r'-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----\s*[A-Za-z0-9+/=]{16,}')),
    ('payment provider secret', re.compile(r'\b(?:sk|rk)_live_[A-Za-z0-9]{16,}')),
    ('cloud access key', re.compile(r'\bAKIA[0-9A-Z]{16}\b')),
    ('source host token', re.compile(r'\bgh[pousr]_[A-Za-z0-9]{30,}')),
    ('chat token', re.compile(r'\bxox[abprs]-[A-Za-z0-9-]{20,}')),
    ('password hash', re.compile(r'\$2[aby]\$\d\d\$[./A-Za-z0-9]{53}|\$argon2(?:id|i|d)\$v=\d+\$[^\s"\']{30,}|\$6\$[./A-Za-z0-9]{1,16}\$[./A-Za-z0-9]{80,}')),
]
ERRORS = [
    ('Python traceback', re.compile(r'Traceback \(most recent call last\)[\s\S]{0,400}?File "[^"\n]{1,300}", line \d+')),
    ('Java stack trace', re.compile(r'\bat [\w$.]{1,200}\([\w$]{1,100}\.java:\d+\)')),
    ('.NET stack trace', re.compile(r'\bin [A-Za-z]:\\[^\n:]{1,300}:line \d+')),
    ('PHP error', re.compile(r'(?:Warning|Fatal error|Notice|Parse error)(?:</b>)?:[^\n]{0,300}? in (?:<b>)?/[\w./-]{1,200}\.php(?:</b>)? on line')),
    ('Node.js stack trace', re.compile(r'\bat [\w$.<>\[\] ]{0,80}\(/[^()\n]{1,200}\.[cm]?js:\d+:\d+\)')),
    ('Ruby stack trace', re.compile(r'(?<![\w./-])/[\w./-]{1,200}\.rb:\d+:in [`\']')),
    ('database error', re.compile(r'SQLSTATE\[|You have an error in your SQL syntax|\bORA-\d{5}\b|psycopg2\.errors|PG::\w+Error|'
                                  r'Unclosed quotation mark after|sqlite3\.OperationalError|SQLITE_ERROR')),
]
CODE_TAG = re.compile(r'<(/?)(?:pre|code|samp|textarea|kbd)\b[^<>]{0,300}>', re.I)
ADMIN_PATH = re.compile(r'/(?:admin|administration|manage|management|console|debug|actuator|phpinfo(?:\.php)?|server-status|jmx)(?:/|$)', re.I)
ADMIN_KEYS = frozenset('env environment settings propertysources config configuration beans threads'.split())
SESSION_COOKIE = re.compile(r'sess|(?:^|[._-])sid$|^sid|auth|token|jwt', re.I)
NOT_SESSION_COOKIE = re.compile(r'csrf|xsrf', re.I)
SESSION_VERBS = re.compile(r'/(?:log-?out|sign-?out|log-?off)(?:[/.]|$)', re.I)


@dataclass(frozen=True)
class Candidate:
    category: str
    endpoint: str
    job_ids: tuple[str, ...]
    signals: tuple[str, ...]
    claim: str
    confirm: str
    alternatives: tuple[str, ...]
    vulnerability_class: str
    severity: str
    confidence: float
    confirmation: str = 'not_applicable'
    confirmation_job_ids: tuple[str, ...] = ()

    def to_dict(self) -> dict:
        return {**asdict(self), 'job_ids': list(self.job_ids), 'signals': list(self.signals),
                'alternatives': list(self.alternatives), 'confirmation_job_ids': list(self.confirmation_job_ids),
                'verification': 'unverified_candidate'}


# Category: (claim, confirmation, alternative explanation, research class, severity reasoning, base confidence)
TEXT = {
    'anonymous_data_access': (
        'Anonymous requests may be able to read personal records at {e}; unverified',
        'Request the same object as its owner, as another controlled identity and for a nonexistent object, and compare the records.',
        'The records may be public by design or synthetic demonstration data.', 'access_control',
        'Depends on whether the records belong to real users: high if private, none if published on purpose.', 0.4),
    'secret_exposure': (
        'The response of {e} may expose credential or key material; unverified',
        'Ask the owner whether the value is live; do not use it. Check whether the file is meant to be served.',
        'The value may be revoked, a test credential or a documented sample.', 'information_disclosure',
        'Critical if the credential is live and privileged, low if revoked or restricted.', 0.45),
    'error_disclosure': (
        'The error output of {e} may disclose internal implementation details; unverified',
        'Repeat the request once and confirm that the same internal detail is returned to an anonymous user.',
        'The output may be documentation or a deliberately enabled development mode.', 'information_disclosure',
        'Usually low alone; a database error on user input deserves an input-handling review.', 0.4),
    'directory_listing': (
        'The server may list the contents of {e} to anonymous users; unverified',
        'Confirm that the listing is served without authentication and that its files are not meant to be public.',
        'The directory may be an intended public download area.', 'information_disclosure',
        'Low unless a listed file is sensitive.', 0.45),
    'session_cookie_flags': (
        'A session cookie set by {e} may be readable by page scripts; unverified',
        'Sign in with a controlled account and check whether this cookie carries the session and lacks HttpOnly.',
        'The cookie may not carry a session or may be short-lived before sign-in.', 'authentication_session',
        'Low alone; raises the impact of any script injection.', 0.3),
    'permissive_cors': (
        'Cross-origin rules of {e} may allow other sites to send credentials; unverified',
        'Send a controlled Origin and check whether a browser would accept the response with credentials.',
        'Browsers reject a wildcard origin combined with credentials, so the effect may be none.', 'cross_service_trust',
        'Low for a literal wildcard; high only if a controlled origin is reflected with credentials.', 0.25),
    'administrative_interface': (
        'An administrative or debug function at {e} may answer without authentication; unverified',
        'Confirm with the owner that the page is administrative and answers a request without any session.',
        'The page may be a public demonstration or protected by another control on use.', 'access_control',
        'High if its functions work anonymously; confirm without using them.', 0.4),
    'state_change_over_get': (
        'The application may change an object through the plain link {e}; unverified',
        'Ask the owner, or test on a disposable object, whether the link changes state without a confirmation step.',
        'The link may only open a confirmation page.', 'business_logic',
        'Low to medium: cross-site requests or prefetching could trigger it.', 0.3),
}


def without_code_samples(body: str) -> str:
    """Text outside code samples, in one pass: page markup is hostile input, so no backtracking."""
    kept, depth, start = [], 0, 0
    for tag in CODE_TAG.finditer(body):
        if not tag.group(1):
            if depth == 0:
                kept.append(body[start:tag.start()])
            depth += 1
        elif depth:
            depth -= 1
            if depth == 0:
                start = tag.end()
    if depth == 0:
        kept.append(body[start:])
    return ' '.join(kept)


def _key(name: str) -> str:
    return re.sub(r'[^a-z]', '', name.lower())


def _personal_kind(key: str, value: object) -> str | None:
    kind = next((kind for kind, names in PERSONAL.items() if key in names), None)
    if kind is None or isinstance(value, bool) or value in (None, '', [], {}):
        return None
    text = value if isinstance(value, str) else str(value) if isinstance(value, (int, float)) else ''
    if text and (PLACEHOLDER.search(text) or not re.search(r'[^\W_]', text)):
        return None
    valid = {'email': lambda: bool(EMAIL.fullmatch(text)) and not ROLE_ADDRESS.match(text),
             'phone': lambda: len(re.sub(r'\D', '', text)) >= 7,
             'postal address': lambda: isinstance(value, dict) or len(text) >= 6 and bool(re.search(r'\d', text)),
             'birth date': lambda: bool(re.search(r'\d{4}-\d\d-\d\d|\d\d[/.]\d\d[/.]\d{4}', text)),
             'person name': lambda: bool(re.search(r'[^\W\d_]{2}', text)),
             'government identifier': lambda: len(re.sub(r'\W', '', text)) >= 6}.get(kind, lambda: bool(text))
    return kind if valid() else None


def _record_kinds(record: dict, depth: int = 0) -> set[str]:
    """Personal value kinds in one record, following nested objects but not other records in lists."""
    found: set[str] = set()
    for name, value in list(record.items())[:100]:
        kind = _personal_kind(_key(str(name)), value)
        if kind:
            found.add(kind)
        if isinstance(value, dict) and depth < 4:
            found |= _record_kinds(value, depth + 1)
    return found


def personal_records(value: object, locator: str = '$', depth: int = 0) -> list[tuple[str, set[str]]]:
    """Records that look like one person's data: (locator, kinds)."""
    if depth > 8:
        return []
    if isinstance(value, list):
        return [item for index, entry in enumerate(value[:20]) for item in personal_records(entry, f'{locator}[{index}]', depth + 1)]
    if not isinstance(value, dict):
        return []
    kinds = _record_kinds(value)
    if 'email' in kinds and kinds & {'person name', 'phone', 'postal address', 'birth date'} or len(kinds) >= 2 and kinds & SENSITIVE:
        return [(locator, kinds)]
    return [item for name, entry in list(value.items())[:100] if isinstance(entry, (dict, list))
            for item in personal_records(entry, f'{locator}.{_key(str(name))[:30]}', depth + 1)]


def _secret_fields(value: object, locator: str = '$', depth: int = 0) -> list[str]:
    if depth > 8:
        return []
    if isinstance(value, list):
        return [item for index, entry in enumerate(value[:50]) for item in _secret_fields(entry, f'{locator}[{index}]', depth + 1)]
    if not isinstance(value, dict):
        return []
    found = []
    for name, entry in list(value.items())[:200]:
        key = _key(str(name))
        if (key in SECRET_KEYS and isinstance(entry, str) and len(entry) >= 8 and len(set(entry)) >= 6
                and not PLACEHOLDER.search(entry)):
            found.append(f'{locator}.{key[:30]}')
        else:
            found.extend(_secret_fields(entry, f'{locator}.{key[:30]}', depth + 1))
    return found


def _json(response: Response) -> object | None:
    if response.kind != 'json':
        return None
    try:
        return json.loads(response.body)
    except (ValueError, RecursionError):
        return None


def _cookie_issue(header: str) -> bool:
    first, *attributes = [part.strip() for part in header.split(';')]
    name, _, value = first.partition('=')
    lowered = [item.lower() for item in attributes]
    expired = any(re.fullmatch(r'max-age=(?:0|-\d+)', item) or item.startswith('expires=') and '1970' in item for item in lowered)
    return bool(value) and not expired and bool(SESSION_COOKIE.search(name)) and not NOT_SESSION_COOKIE.search(name) and 'httponly' not in lowered


def _signals(path: str, response: Response) -> dict[str, list[str]]:
    """Category -> signals for one response."""
    found: dict[str, list[str]] = {}
    body, document = response.body, _json(response)
    if response.status == 200 and document is not None:
        records = personal_records(document)
        if records:
            kinds = sorted(set().union(*(kinds for _, kinds in records)))
            found['anonymous_data_access'] = [f'{len(records)} record(s) with ' + ', '.join(kinds), 'first at ' + records[0][0]]
    if response.status == 200:
        secrets = [name for name, pattern in SECRETS for match in pattern.finditer(body)
                   if not PLACEHOLDER.search(match.group()) and len(set(match.group())) >= 8]
        secrets += ['field ' + locator for locator in _secret_fields(document)]
        if secrets:
            found['secret_exposure'] = sorted(set(secrets))[:5]
    visible = body if response.status >= 500 else without_code_samples(body)
    if response.kind in {'html', 'json', 'text', 'xml'}:
        text = visible.replace('\\n', '\n') if response.kind == 'json' else visible
        errors = [name for name, pattern in ERRORS if pattern.search(text)]
        if errors:
            found['error_disclosure'] = [*errors[:3], f'HTTP {response.status}']
    if response.kind == 'html' and response.status == 200:
        if re.search(r'<title>\s*Index of /', body, re.I) and re.search(r'Parent Directory|href="\.\./"', body, re.I):
            found['directory_listing'] = ['server-generated index']
    if response.status == 200 and ADMIN_PATH.search(path) and not re.search(r'type\s*=\s*["\']?password', body, re.I):
        if response.kind == 'html' and re.search(r'<form\b[^>]*method\s*=\s*["\']?post|<table\b', body, re.I):
            found['administrative_interface'] = ['administrative path with functions or records']
        elif isinstance(document, dict) and {_key(str(name)) for name in document} & ADMIN_KEYS:
            found['administrative_interface'] = ['administrative path with runtime configuration']
    cookies = [header for header in response.headers.get('set-cookie', []) if _cookie_issue(header)]
    if cookies:
        found['session_cookie_flags'] = ['session-like cookie without HttpOnly']
    origin = (response.headers.get('access-control-allow-origin') or [''])[-1].strip()
    if origin in {'*', 'null'} and (response.headers.get('access-control-allow-credentials') or [''])[-1].strip().lower() == 'true':
        found['permissive_cors'] = [f'origin {origin} with credentials']
    return found


def absent_identifier(value: str) -> str | None:
    """An identifier of the same form that should not exist."""
    if not IDENTIFIER.fullmatch(value):
        return None
    if value.isdigit():
        return '9' * max(9, len(value))
    if re.fullmatch(r'[0-9a-fA-F]{8}-[0-9a-fA-F-]{27}', value):
        return '00000000-0000-4000-8000-00000000a51a'
    if re.fullmatch(r'[0-9a-fA-F]+', value):
        return ('a51a' * 40)[:len(value)]
    return ('aria0control0' * 12)[:max(16, len(value))]


def control_url(category: str, url: str) -> str:
    """A comparable resource that should not exist."""
    parts = urlsplit(url)
    base, path = f'{parts.scheme}://{parts.netloc}', (parts.path or '/').rstrip('/')
    if category == 'directory_listing':
        return f'{base}{path}/aria-control-00/'
    name, _, value = parts.query.partition('=')
    absent = absent_identifier(value) if name else None
    if absent:
        return f'{base}{path}?{name}={absent}'
    segments = path.split('/')
    for index in range(len(segments) - 1, -1, -1):
        absent = absent_identifier(segments[index])
        if absent:
            return base + '/'.join([*segments[:index], absent, *segments[index + 1:]])
    parent, _, name = path.rpartition('/')
    return f'{base}{parent}/aria-control-{name[:20]}'


def _same_page(left: Response, right: Response) -> bool:
    return left.status == right.status and left.body == right.body


def _confirmation(frontier: Frontier, category: str, url: str) -> tuple[str, tuple[str, ...]]:
    """Outcome of repeating the request and of its control, from receipts only."""
    if category not in CONFIRMABLE:
        return 'not_applicable', ()
    path = urlsplit(url).path or '/'
    repeat = frontier.confirmations.get(('repeat', url))
    if repeat is None:
        return ('unavailable' if ('repeat', url) in frontier.unconfirmable else 'pending'), ()
    job_id, response = repeat
    if response is None or response.status in {429, 502, 503, 504}:
        return 'unavailable', (job_id,)
    if category not in _signals(path, response):
        return 'not_reproduced', (job_id,)
    if category not in CONTROLLED:
        return 'reproduced', (job_id,)
    target = control_url(category, url)
    control = frontier.confirmations.get(('control', target))
    if control is None:
        return ('reproduced_without_control' if ('control', target) in frontier.unconfirmable else 'pending'), (job_id,)
    control_job, answer = control
    if answer is None or answer.status == 429 or answer.status >= 500:
        return 'reproduced_without_control', (job_id, control_job)
    signal = category in _signals(urlsplit(target).path or '/', answer)
    # An administrative area may well be open as a whole; only the same page for a path that
    # does not exist shows a shell.
    generic = _same_page(response, answer) if category == 'administrative_interface' else signal
    return ('generic_response' if generic else 'reproduced_with_control'), (job_id, control_job)


def outstanding(frontier: Frontier) -> list[tuple[str, str]]:
    """Requests that would still decide the strongest candidates."""
    result = []
    for item, url in _ranked(frontier)[:MAX_CONFIRMED]:
        if item.confirmation != 'pending':
            continue
        if ('repeat', url) not in frontier.confirmations:
            result.append(('repeat', url))
        else:
            result.append(('control', control_url(item.category, url)))
    return list(dict.fromkeys(result))


def interpret(frontier: Frontier) -> list[Candidate]:
    """Candidates for human confirmation, strongest first. Same receipts, same result."""
    return [item for item, _ in _ranked(frontier)]


def _ranked(frontier: Frontier) -> list[tuple[Candidate, str]]:
    merged: dict[tuple[str, str], tuple[list[str], set[str]]] = {}
    examples: dict[tuple[str, str], str] = {}
    protected: dict[str, int] = {}
    for url, response in frontier.responses.values():
        if response.status in {401, 403}:
            group = '/'.join((urlsplit(url).path or '/').split('/')[:3])
            protected[group] = protected.get(group, 0) + 1
    for key, (url, response) in frontier.responses.items():
        path = urlsplit(url).path or '/'
        entry = frontier.endpoints.get(f'{frontier._origin(url)}{template(path)}')
        jobs = entry['job_ids'] if entry else []
        if key not in frontier.signals:
            frontier.signals[key] = _signals(path, response)
        for category, signals in frontier.signals[key].items():
            if category == 'anonymous_data_access' and protected.get('/'.join(path.split('/')[:3]), 0) >= 2:
                signals = [*signals, 'sibling endpoints require authentication']
            examples.setdefault((category, template(path)), url)
            known, cited = merged.setdefault((category, template(path)), ([], set()))
            known.extend(item for item in signals if item not in known)
            cited.update(jobs[:3])
    for label, reason in frontier.skipped.items():
        shape = template(label.split('?', 1)[0])
        if reason == 'possible_state_change' and ('{id}' in shape or '?' in label) and not SESSION_VERBS.search(shape + '/'):
            source = frontier.skip_sources.get(label)
            if source and source not in {'start', 'seed', 'browser'}:
                known, cited = merged.setdefault(('state_change_over_get', shape), ([], set()))
                if 'link with a state-changing verb' not in known:
                    known.append('link with a state-changing verb')
                cited.add(source)
    result = []
    for (category, endpoint), (signals, jobs) in merged.items():
        if not jobs:
            continue  # no receipt, no candidate
        claim, confirm, alternative, kind, severity, confidence = TEXT[category]
        if 'sibling endpoints require authentication' in signals:
            confidence += 0.1
        url = examples.get((category, endpoint), '')
        outcome, receipts = _confirmation(frontier, category, url)
        result.append((-confidence, Candidate(
            category, endpoint, tuple(sorted(jobs)[:2]), tuple(signals[:6]), claim.format(e=endpoint)[:300], confirm, (alternative,), kind,
            severity, round(0.1 if outcome in REJECTED_OUTCOMES else confidence + {'reproduced_with_control': 0.15, 'reproduced': 0.05,
                                                                                  'reproduced_without_control': 0.05}.get(outcome, 0), 2),
            outcome, receipts), url))
    # Ranked by the passive signal, so an outcome never changes which candidates are confirmed.
    result.sort(key=lambda entry: (entry[0], entry[1].category, entry[1].endpoint))
    return [(item, url) for _, item, url in result[:MAX_CANDIDATES]]
