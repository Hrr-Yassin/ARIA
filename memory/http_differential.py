"""Deterministic differential analysis of controlled-identity HTTP responses.

Given saved responses for the object owner and a second controlled identity (plus
optional anonymous, negative and own-object controls), decide whether the second
identity received owner-specific content, and how strong that observation is.

What it reasons about, which digest equality cannot:
  * owner-specific values are found by value type and subtracted against controls,
    so boilerplate, public content and the requester's own data are not leaks;
  * per-request noise (ids, timestamps, nonces) is ignored;
  * values reflected from the request URL are ignored, so error messages that echo
    an object id are not leaks;
  * HTTP 200 bodies that deny access or carry no content are recognised;
  * JSON, HTML, text/CSV and binary bodies are all handled.

No I/O, no clocks, no randomness. Raw response values are never emitted, only locators
(sanitized JSON paths or line numbers), value kinds and counts. The result is an
observation for human review, never a confirmed finding.
"""
from __future__ import annotations

import difflib
import hashlib
import hmac
import html as html_lib
import json
import re
import zlib
from dataclasses import dataclass, field
from typing import NamedTuple
from urllib.parse import unquote, urlsplit

MAX_BODY = 1_048_576
MAX_RAW = MAX_BODY + 65_536
MAX_LEAVES = 2_000
MAX_LINES = 2_000
MAX_DEPTH = 24
MAX_LIST = 200
MAX_EMBEDDED = 8
MAX_REPORTED = 20
MAX_LOCATORS = 5
SIMILARITY_WINDOW = 4_000
SIMILARITY_THRESHOLD = 0.95
LEAK_SCORE = 3  # summed weight needed for a leak
LEAK_ANCHOR = 2  # at least one leaked value this specific
FREE_TEXT_WORDS = 12  # an exact match of this many words is specific content
HEADER_NAMES = ('location', 'content-disposition', 'link', 'content-location')

EMAIL = re.compile(r'[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+')
UUID = re.compile(r'\b[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}\b')
CREDENTIAL = re.compile(
    r'\b(?:(?:sk|pk|rk)_(?:live|test)_[A-Za-z0-9]{8,}|AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}'
    r'|xox[abprs]-[A-Za-z0-9-]{10,}|eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,})\b')
HEX = re.compile(r'\b[0-9a-fA-F]{24,}\b')
OPAQUE = re.compile(r'\b(?=[A-Za-z0-9+/_-]*\d)(?=[A-Za-z0-9+/_-]*[A-Za-z])[A-Za-z0-9+/_-]{28,}={0,2}')
LONG_NUMBER = re.compile(r'(?<![\d.])\d{6,}(?![\d.])')
PHONE = re.compile(r'(?<!\w)(?:\+\d{1,3}[\s.-]?\(?\d{2,4}\)?[\s.-]?\d{3,4}[\s.-]?\d{3,4}|\(\d{3}\)\s?\d{3}-\d{4})(?!\w)')
ADDRESS = re.compile(
    r'\b\d{1,5}\s+(?:[A-Z][a-z]+\s+){1,4}(?:Lane|Road|Street|Avenue|Drive|Court|Boulevard|Blvd|Way|Place|Square|'
    r'Terrace|Close|Crescent|Ln|Rd|St|Ave|Dr|Ct)\b(?:,\s*[A-Z][a-z]+(?:\s[A-Z][a-z]+)*)?')
NAME = re.compile(r'\b[A-Z][a-z]{2,}(?:\s+[A-Z][a-z]{2,}){1,2}\b')
AMOUNT = re.compile(r'(?<![\w.])\$?\d{1,9}[.,]\d{2}(?![\w.])')
CODE = re.compile(r'(?=[A-Za-z0-9_-]*\d)(?=[A-Za-z0-9_-]*[A-Za-z])[A-Za-z0-9]+(?:[-_][A-Za-z0-9]+)+')
PERCENT = re.compile(r'%[0-9A-Fa-f]{2}')
TIMESTAMP = re.compile(r'^\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}')
DENIAL = re.compile(
    r"(?:access|permission)s?\s+(?:is\s+)?denied|forbidden|not\s+(?:be\s+)?(?:authori[sz]ed|permitted|allowed)"
    r"|unauthori[sz]ed|insufficient\s+(?:privilege|permission|scope|right)"
    r"|(?:do(?:es)?\s+not|don't|cannot|can't)\s+(?:have\s+)?(?:access|permission)"
    r"|(?:login|sign[\s-]?in|authentication)\s+(?:is\s+)?required"
    r"|(?:please|must|need\s+to|have\s+to)\s+(?:log|sign)\s?in\b|(?:log|sign)\s?in\s+to\s+(?:continue|view|access|proceed)"
    r"|session\s+(?:has\s+)?expired|not\s+available\s+for\s+this\s+account|request\s+blocked|access\s+blocked",
    re.I)
NOT_FOUND = re.compile(r'\b(?:no\s+such|not\s+found|does\s+not\s+exist|doesn\'t\s+exist|unknown\s+\w+)\b', re.I)
EMBEDDED_JSON = re.compile(
    r'<script\b[^>]*type\s*=\s*["\']?application/(?:ld\+)?json["\']?[^>]*>(.*?)</script\s*>', re.I | re.S)
EMBEDDED_ASSIGNMENT = re.compile(r'(?:window\.)?__[A-Za-z_]+__\s*=\s*(\{.*?\})\s*;?\s*</script', re.S)
LOGIN_FORM = re.compile(r'<input[^>]+type\s*=\s*["\']?password', re.I)
LOGIN_REDIRECT = re.compile(r'login|log-in|signin|sign-in|sso|oauth|/auth|authenticate|accounts?\.', re.I)
VOLATILE_KEY = re.compile(
    r'^x?(?:requestid|reqid|traceid|spanid|correlationid|amzntraceid|nonce|csrf\w*|xsrf\w*|servedat|renderedat|'
    r'generatedat|timestamp|ts|now|date|servertime|elapsed\w*|duration\w*|latency\w*|etag)$')
VOLATILE_LINE = re.compile(r'request[\s_-]?id|trace|nonce|csrf|generated|rendered|served|timestamp|session', re.I)
CHROME = re.compile(r'<(script|style|head|nav|header|footer|aside|noscript)\b.*?</\1\s*>|<!--.*?-->', re.I | re.S)
TAGS = re.compile(r'<[^>]+>')
ATTRIBUTE = re.compile(r"""\b(value|content|title|alt|href|data-[\w-]+)\s*=\s*(?:"([^"]*)"|'([^']*)')""", re.I)
BINARY_TYPES = ('application/pdf', 'application/octet-stream', 'application/zip', 'application/gzip',
                'application/x-', 'image/', 'audio/', 'video/', 'font/')
SENSITIVITY_KEYS = (
    ('credential', ('passw', 'secret', 'token', 'apikey', 'privatekey', 'credential', 'sessionid', 'authkey')),
    ('financial', ('card', 'iban', 'account', 'salary', 'balance', 'tax', 'swift', 'routing')),
    ('pii', ('email', 'phone', 'mobile', 'address', 'ssn', 'social', 'dob', 'birth', 'passport', 'firstname',
             'lastname', 'fullname', 'displayname', 'username', 'customername', 'ownername', 'givenname',
             'familyname')))
KIND_SENSITIVITY = {'email': 'pii', 'phone': 'pii', 'address': 'pii', 'name': 'pii', 'credential': 'credential',
                    'uuid': 'identifier', 'hex_id': 'identifier', 'opaque_id': 'identifier',
                    'number_id': 'identifier', 'code': 'identifier', 'identical_body': 'content',
                    'free_text': 'content'}
LIMITATIONS = (
    'Observation for human review. It does not establish authorization failure or a vulnerability.',
    'Owner-specific content is inferred from value types and the supplied controls; headers and '
    'semantically equivalent but textually different content are not compared.',
    'Negative and own-object controls are researcher assertions about the resources they request.')


class Capture(NamedTuple):
    raw: bytes
    url: str


@dataclass
class Item:
    weight: int
    kind: str
    sensitivity: str
    locators: set = field(default_factory=set)


@dataclass
class Response:
    status: int
    headers: dict
    content_type: str
    body: bytes
    kind: str
    json: object = None
    text: str = ''


@dataclass
class Body:
    response: Response
    items: dict
    volatile: list
    shape: frozenset
    values: frozenset
    visible: str
    digest: str


def parse_response(raw: bytes) -> Response:
    if len(raw) > MAX_RAW:
        raise ValueError('Response exceeds analysis limit')
    head, separator, body = raw.partition(b'\r\n\r\n')
    if not separator:
        raise ValueError('Expected an HTTP response')
    lines = head.decode('iso-8859-1').split('\r\n')
    match = re.fullmatch(r'HTTP/1\.[01] ([1-5][0-9]{2})(?: .*)?', lines[0])
    if not match:
        raise ValueError('Invalid response status')
    headers: dict = {}
    for line in lines[1:]:
        key, colon, value = line.partition(':')
        if not colon:
            raise ValueError('Invalid response header')
        key = key.lower()
        headers[key] = value.strip() if key not in headers else headers[key] + ', ' + value.strip()
    if 'chunked' in headers.get('transfer-encoding', '').lower():
        body = _dechunk(body)
    if 'gzip' in headers.get('content-encoding', '').lower():
        body = _gunzip(body)
    if len(body) > MAX_BODY:
        raise ValueError('Response body exceeds analysis limit')
    content_type = headers.get('content-type', '').split(';')[0].strip().lower()
    kind, parsed, text = _sniff(content_type, body, headers.get('content-type', ''))
    return Response(int(match[1]), headers, content_type, body, kind, parsed, text)


def _dechunk(body: bytes) -> bytes:
    out, position = bytearray(), 0
    while True:
        end = body.find(b'\r\n', position)
        if end < 0:
            raise ValueError('Invalid chunked body')
        size = int(body[position:end].split(b';')[0].strip() or b'0', 16)
        position = end + 2
        if size == 0:
            return bytes(out)
        out += body[position:position + size]
        if len(out) > MAX_BODY:
            raise ValueError('Response body exceeds analysis limit')
        position += size + 2


def _gunzip(body: bytes) -> bytes:
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    try:
        out = decoder.decompress(body, MAX_BODY + 1)
    except zlib.error:
        raise ValueError('Invalid compressed body') from None
    if len(out) > MAX_BODY:
        raise ValueError('Response body exceeds analysis limit')
    return out


def _decode(body: bytes, header: str, content_type: str) -> str | None:
    """Honor a declared charset; text types fall back to latin-1 rather than being treated as binary."""
    declared = re.search(r'charset\s*=\s*"?([\w.:-]+)', header, re.I)
    names = [declared.group(1)] if declared else []
    names.append('utf-8')
    if content_type.startswith('text/') or content_type.endswith(('xml', 'json', 'csv', 'yaml')):
        names.append('latin-1')
    for name in names:
        try:
            return body.decode(name)
        except (UnicodeDecodeError, LookupError):
            continue
    return None


def _sniff(content_type: str, body: bytes, header: str = ''):
    if not body.strip():
        return 'empty', None, ''
    if content_type.startswith(BINARY_TYPES):
        return 'binary', None, ''
    text = _decode(body, header, content_type)
    if text is None or '\x00' in text:
        return 'binary', None, ''
    jsonish = content_type == 'application/json' or content_type.endswith('+json') or (
        content_type in ('', 'text/plain') and text.lstrip()[:1] in ('{', '['))
    if jsonish:
        try:
            return 'json', json.loads(text), text
        except (ValueError, RecursionError):
            pass
    if 'html' in content_type or re.search(r'<\s*(?:html|body|!doctype)', text[:2048], re.I):
        return 'html', None, text
    return 'text', None, text


def normalize(value) -> str:
    return ' '.join(str(value).split()).casefold()


def _key_class(key: str) -> str:
    flat = re.sub(r'[^a-z0-9]', '', key.lower())
    for name, needles in SENSITIVITY_KEYS:
        if any(needle in flat for needle in needles):
            return name
    return ''


def _volatile_key(key: str) -> bool:
    return bool(VOLATILE_KEY.fullmatch(re.sub(r'[^a-z0-9]', '', key.lower())))


def _segment(key) -> str:
    """Keep only plain identifier-looking key names in locators; keys may themselves be data."""
    key = str(key)
    if re.fullmatch(r'[A-Za-z_][A-Za-z0-9_-]{0,39}', key) and not HEX.search(key) and not EMAIL.search(key):
        return key
    return '*'


def request_tokens(url: str) -> list:
    parts = urlsplit(url)
    words = set(re.findall(r'[A-Za-z0-9]{3,}', unquote(parts.path + ' ' + parts.query)))
    return sorted((w for w in words if len(w) >= 5 or any(c.isdigit() for c in w)), key=lambda w: (-len(w), w))


def _strip_reflected(text: str, tokens: list) -> str:
    if not tokens:
        return text
    pattern = r'(?<![A-Za-z0-9])(?:' + '|'.join(re.escape(token) for token in tokens) + r')(?![A-Za-z0-9])'
    return re.sub(pattern, ' ', text, flags=re.I)


def _add(items: dict, text: str, weight: int, kind: str, sensitivity: str, locator: str) -> None:
    key = re.sub(r'\D', '', text) if kind == 'phone' else normalize(text)
    if weight < 1 or not key:
        return
    item = items.get(key)
    if item is None:
        items[key] = Item(weight, kind, sensitivity or KIND_SENSITIVITY.get(kind, 'other'), {locator})
        return
    if weight > item.weight:
        item.weight, item.kind = weight, kind
        item.sensitivity = sensitivity or KIND_SENSITIVITY.get(kind, item.sensitivity)
    if len(item.locators) < MAX_LOCATORS:
        item.locators.add(locator)


PATTERNS = ((CREDENTIAL, 3, 'credential'), (EMAIL, 3, 'email'), (UUID, 3, 'uuid'), (HEX, 3, 'hex_id'),
            (OPAQUE, 3, 'opaque_id'), (LONG_NUMBER, 3, 'number_id'), (PHONE, 3, 'phone'),
            (ADDRESS, 2, 'address'), (NAME, 2, 'name'), (AMOUNT, 1, 'amount'))


def _hits(text: str):
    """Yield (matched text, weight, kind) for specific-looking substrings of free text.

    Strongest, then longest, matches win; a weaker match inside an accepted span (a name
    inside an address) is dropped so one value is never counted twice.
    """
    found = []
    for order, (pattern, weight, kind) in enumerate(PATTERNS):
        for match in pattern.finditer(text):
            found.append((-weight, match.start() - match.end(), order, match.start(), match.end(),
                          match.group(0), weight, kind))
    found.sort()
    taken: list = []
    for _, _, _, start, end, value, weight, kind in found:
        if any(start < other_end and other_start < end for other_start, other_end in taken):
            continue
        taken.append((start, end))
        yield value, weight, kind


def _leaf_items(items: dict, value, key: str, locator: str, tokens: list) -> None:
    if value is None or isinstance(value, bool):
        return
    key_class = _key_class(key)
    if isinstance(value, (int, float)):
        text = str(value)
        if isinstance(value, int) and (946_684_800 <= value <= 4_102_444_800
                                       or 946_684_800_000 <= value <= 4_102_444_800_000):
            return
        if any(text == token for token in tokens):
            return
        if isinstance(value, int) and len(text) >= 6:
            _add(items, text, 3, 'number_id', key_class, locator)
        elif key_class in ('financial', 'pii', 'credential'):
            _add(items, text, 2, 'sensitive_field', key_class, locator)
        elif isinstance(value, float):
            _add(items, text, 1, 'amount', key_class, locator)
        return
    if not isinstance(value, str):
        return
    value = unquote(value) if PERCENT.search(value) else value
    text = _strip_reflected(value[:4_000], tokens).strip()
    if len(text) < 3 or TIMESTAMP.match(text):
        return
    override = key_class if key_class in ('credential', 'financial') else ''
    for found, weight, kind in _hits(text):
        _add(items, found, weight, kind, override, locator)
    if CODE.fullmatch(text) and len(text) >= 6:
        _add(items, text, 2, 'code', key_class, locator)
    if len(text.split()) >= FREE_TEXT_WORDS:
        _add(items, text, 3, 'free_text', key_class, locator)
    if key_class and len(text) >= 3 and normalize(text) not in items:
        _add(items, text, 2, 'sensitive_field', key_class, locator)


def _walk_json(root, tokens: list, items: dict, prefix: str = '$'):
    """Collect value items from parsed JSON; return (volatile paths, shape, values)."""
    volatile, shape, values = [], set(), set()
    stack = [(root, prefix, '', 0)]
    count = 0
    while stack and count < MAX_LEAVES:
        node, path, key, depth = stack.pop()
        if isinstance(node, dict) and depth < MAX_DEPTH:
            for child_key in sorted(node, key=str):
                stack.append((node[child_key], f'{path}.{_segment(child_key)}', str(child_key), depth + 1))
        elif isinstance(node, list) and depth < MAX_DEPTH:
            for child in node[:MAX_LIST]:
                stack.append((child, f'{path}[]', key, depth + 1))
        elif not isinstance(node, (dict, list)):
            count += 1
            if _volatile_key(key):
                volatile.append(path)
                continue
            shape.add((path, type(node).__name__))
            if node is not None and not isinstance(node, bool):
                values.add(normalize(_strip_reflected(str(node), tokens)))
            _leaf_items(items, node, key, path, tokens)
    return volatile, shape, values


def _json_body(response: Response, tokens: list) -> Body:
    items: dict = {}
    volatile, shape, values = _walk_json(response.json, tokens, items)
    visible = ' '.join(sorted(v for v in values if v))[:SIMILARITY_WINDOW]
    return Body(response, items, sorted(set(volatile)), frozenset(shape), frozenset(values), visible,
                hashlib.sha256(response.body).hexdigest())


def _embedded_json(html_text: str, tokens: list, items: dict) -> None:
    """Server-rendered pages often embed their data as JSON inside script tags."""
    blocks = [m.group(1) for m in EMBEDDED_JSON.finditer(html_text)]
    blocks += [m.group(1) for m in EMBEDDED_ASSIGNMENT.finditer(html_text)]
    for number, block in enumerate(blocks[:MAX_EMBEDDED]):
        try:
            parsed = json.loads(block)
        except (ValueError, RecursionError):
            continue
        _walk_json(parsed, tokens, items, f'script{number}:$')


def _tag_text(match) -> str:
    """Replace a tag by the values of its data-bearing attributes (prefilled fields, mailto links)."""
    values = []
    for name, double, single in ATTRIBUTE.findall(match.group(0)):
        value = double or single
        if name.lower() == 'href':
            if not value.lower().startswith(('mailto:', 'tel:')):
                continue
            value = value.split(':', 1)[1]
        values.append(html_lib.unescape(value))
    return '\n' + '\n'.join(values) + '\n'


def _text_body(response: Response, tokens: list) -> Body:
    text = response.text
    items: dict = {}
    if response.kind == 'html':
        _embedded_json(text, tokens, items)
        text = html_lib.unescape(TAGS.sub(_tag_text, CHROME.sub(' ', text)))
    lines = [line.strip() for line in text.splitlines()][:MAX_LINES * 2]
    lines = [line for line in lines if line][:MAX_LINES]
    kept = []
    for number, line in enumerate(lines, 1):
        line = _strip_reflected(unquote(line) if PERCENT.search(line) else line, tokens)
        volatile = bool(VOLATILE_LINE.search(line))
        kept.append(re.sub(r'\s+', ' ', line) if not volatile else '')
        for found, weight, kind in _hits(line):
            if volatile and kind in ('uuid', 'hex_id', 'opaque_id', 'number_id'):
                continue
            _add(items, found, weight, kind, '', f'line:{number}')
    visible = ' '.join(part for part in kept if part)[:SIMILARITY_WINDOW]
    return Body(response, items, [], frozenset(), frozenset(), visible,
                hashlib.sha256(response.body).hexdigest())


def _header_items(items: dict, response: Response, tokens: list) -> None:
    for name, value in sorted(response.headers.items()):
        if (name.startswith('x-') or name in HEADER_NAMES) and not _volatile_key(name):
            _leaf_items(items, value, name, f'header:{name}', tokens)


def build(capture: Capture) -> Body:
    response = parse_response(capture.raw)
    tokens = request_tokens(capture.url)
    if response.kind == 'json':
        body = _json_body(response, tokens)
    elif response.kind in ('html', 'text'):
        body = _text_body(response, tokens)
    else:
        body = Body(response, {}, [], frozenset(), frozenset(), '', hashlib.sha256(response.body).hexdigest())
    _header_items(body.items, response, tokens)
    return body


def _similar(left: Body, right: Body) -> bool:
    a, b = left.response, right.response
    if a.kind != b.kind:
        return False
    if a.kind == 'empty':
        return True
    if a.kind == 'binary':
        return left.digest == right.digest
    if a.kind == 'json':
        return left.shape == right.shape and left.values == right.values
    if not left.visible or not right.visible:
        return left.visible == right.visible
    return difflib.SequenceMatcher(None, left.visible, right.visible, autojunk=False).ratio() >= SIMILARITY_THRESHOLD


def _score(items: dict) -> tuple:
    weights = [item.weight for item in items.values()]
    return sum(weights), max(weights, default=0)


def _qualifies(items: dict) -> bool:
    score, anchor = _score(items)
    return score >= LEAK_SCORE and anchor >= LEAK_ANCHOR


def _denial(other: Body) -> str | None:
    response = other.response
    status = response.status
    if status in (401, 403, 407):
        return 'explicit_status'
    if status in (404, 410):
        return 'not_found'
    if status == 429:
        return 'rate_limited'
    if status >= 500:
        return 'server_error'
    if 300 <= status < 400:
        return 'redirect_to_authentication' if LOGIN_REDIRECT.search(response.headers.get('location', '')) \
            else 'redirect_other'
    if response.kind == 'empty':
        return 'empty'
    if response.kind == 'html' and LOGIN_FORM.search(response.text):
        return 'soft_denial'
    sample = other.visible if response.kind != 'json' else ' '.join(sorted(
        v for v in other.values if v))[:SIMILARITY_WINDOW]
    if len(response.body) <= 8_000:
        if DENIAL.search(sample):
            return 'soft_denial'
        if NOT_FOUND.search(sample) and not other.items:
            return 'soft_not_found'
    return None


def _entry(key: str, item: Item) -> dict:
    return {'locator': sorted(item.locators)[0], 'kind': item.kind, 'weight': item.weight,
            'sensitivity': item.sensitivity}


def _status_only(expected: str, o: Body, x: Body, controls: dict) -> dict:
    """HEAD responses have no body, so only the refusal status carries information."""
    status = x.response.status
    needs = []
    if status in (401, 403, 407):
        cls, reason = ('enforced' if expected == 'deny' else 'unexpected_denial'), 'Access was refused.'
    elif status in (404, 410):
        cls = 'not_found_concealment' if expected == 'deny' else 'unexpected_denial'
        reason = 'The resource is reported as absent to the other identity.'
    else:
        cls, reason = 'inconclusive', ('A success, redirect or error status alone does not show what content '
                                       'would be served; HEAD responses carry no body.')
        needs.append('get_capture: capture the same resource with GET to inspect the content')
    return {'classification': cls, 'candidate': False, 'evidence_strength': 'none', 'denial': None,
            'response_status': {name: body.response.status for name, body in
                                (('owner', o), ('other', x)) if body is not None},
            'leaked': [], 'leaked_count': 0, 'leak_weight': 0, 'exposed_data_classes': [],
            'controls': {'anonymous': controls.get('anonymous') is not None,
                         'negative': controls.get('negative') is not None,
                         'requester_control': controls.get('control') is not None},
            'volatile_ignored': [], 'needs': needs, 'reasons': [reason], 'limitations': list(LIMITATIONS)}


def analyze(expected: str, owner: Capture, other: Capture, anonymous: Capture | None = None,
            negative: Capture | None = None, control: Capture | None = None, method: str = 'GET',
            digest_key: bytes | None = None) -> dict:
    """Return a bounded, value-free observation about what the other identity received.

    With ``digest_key`` the result also carries ``leak_digest``: a keyed digest of the leaked
    values, so equal leaks can be recognised across runs without retaining the values.
    """
    if expected not in ('allow', 'deny'):
        raise ValueError('A recorded allow or deny expectation is required')
    o, x = build(owner), build(other)
    if method == 'HEAD':
        return _status_only(expected, o, x, {'anonymous': anonymous, 'negative': negative, 'control': control})
    p = build(anonymous) if anonymous else None
    n = build(negative) if negative else None
    c = build(control) if control else None
    reasons = []

    shared_controls = set()
    for body in (n, c):
        if body is not None:
            shared_controls |= set(body.items)
    specific = {k: i for k, i in o.items.items() if k not in shared_controls}
    leaked_raw = {k: i for k, i in specific.items() if k in x.items}
    leaked_private = {k: i for k, i in leaked_raw.items() if p is None or k not in p.items}
    leaked_public = {k: i for k, i in leaked_raw.items() if p is not None and k in p.items}
    both_ok = 200 <= o.response.status < 300 and 200 <= x.response.status < 300
    if both_ok and len(x.response.body) >= 64 and o.digest == x.digest \
            and all(b is None or b.digest != o.digest for b in (n, c)):
        identical = Item(3, 'identical_body', 'content', {'body'})
        (leaked_public if p is not None and p.digest == o.digest and 200 <= p.response.status < 300
         else leaked_private)['sha256:' + o.digest] = identical

    denial = _denial(x)
    own = {k for k, i in x.items.items() if c is not None and k in c.items}
    independent = sum(1 for item in leaked_private.values() if item.weight >= 3)
    if denial == 'soft_denial' and _qualifies(leaked_private) and independent < 2:
        reasons.append(f'{len(leaked_private)} possible owner-specific value(s) were set aside because the response '
                       'states that access is denied and only one independent identifier matched.')
        leaked_private = {}
    if _qualifies(leaked_private):
        cls = 'violation_candidate' if expected == 'deny' else 'consistent_with_expectation'
        leaked = leaked_private
        reasons.append(f'The other identity received {len(leaked)} owner-specific value(s) '
                       f'(summed weight {_score(leaked)[0]}) that the supplied controls do not explain.')
        if denial in ('soft_denial', 'soft_not_found'):
            reasons.append('Denial wording is present, but owner-specific content is also present.')
    elif _qualifies(leaked_public):
        cls = 'publicly_accessible' if expected == 'deny' else 'consistent_with_expectation'
        leaked = leaked_public
        reasons.append('The same owner-specific content is returned without credentials; confirm intended visibility.')
    else:
        leaked = {}
        if denial in ('explicit_status', 'redirect_to_authentication', 'soft_denial'):
            cls = 'enforced' if expected == 'deny' else 'unexpected_denial'
            reasons.append(f'Access was refused ({denial.replace("_", " ")}).')
        elif denial in ('not_found', 'soft_not_found'):
            cls = 'not_found_concealment' if expected == 'deny' else 'unexpected_denial'
            reasons.append('The resource is reported as absent to the other identity.')
        elif denial == 'empty':
            cls = 'no_owner_content'
            reasons.append('The response body is empty.')
        elif denial in ('rate_limited', 'server_error', 'redirect_other'):
            cls = 'inconclusive'
            reasons.append(f'The response ({denial.replace("_", " ")}) does not show access or refusal.')
        elif not o.items:
            cls = 'inconclusive'
            reasons.append('The owner response has no identifying values to look for.')
        elif own and not (set(o.items) & (set(x.items) - shared_controls)):
            cls = 'requester_own_data'
            reasons.append('The response matches the other identity\'s own-object control, not the owner\'s data.')
        elif n is not None and n.response.status < 300 and _similar(x, n):
            denial = 'indistinguishable_from_negative_control'
            cls = 'enforced' if expected == 'deny' else 'unexpected_denial'
            reasons.append('The response is indistinguishable from the negative control.')
        elif not x.items:
            cls = 'no_owner_content'
            reasons.append('The response carries no identifying values.')
        elif expected == 'allow':
            cls = 'consistent_with_expectation'
            reasons.append('Content was served and no unexpected owner-specific data was identified.')
        else:
            cls = 'inconclusive'
            reasons.append('Content was served but does not match the owner\'s identifying values.')

    candidate = cls == 'violation_candidate'
    strength = 'none'
    if candidate:
        high = any(i.weight >= 3 for i in leaked.values())
        if n is not None and c is not None and high:
            strength = 'strong'
        elif (n is not None or c is not None) and (high or _score(leaked)[0] >= 4):
            strength = 'moderate'
        else:
            strength = 'weak'
    needs = []
    if n is None:
        needs.append('negative_control: the other identity requesting a resource known not to exist')
    if c is None:
        needs.append('requester_control: the other identity requesting its own object')
    if candidate and p is None:
        needs.append('anonymous_baseline: the same resource requested without credentials')
    if cls == 'inconclusive' and denial in ('rate_limited', 'server_error', 'redirect_other'):
        needs.append('repeat_or_follow: repeat the request later or capture the redirect target')
    ranked = sorted(leaked.items(), key=lambda pair: (-pair[1].weight, sorted(pair[1].locators)[0]))
    classes = sorted({i.sensitivity for i in leaked.values() if i.sensitivity not in ('other', '')})
    extra = {}
    if digest_key is not None and candidate:
        extra['leak_digest'] = hmac.new(digest_key, '\n'.join(sorted(leaked)).encode(), hashlib.sha256).hexdigest()
    return {**extra,
        'classification': cls, 'candidate': candidate, 'evidence_strength': strength, 'denial': denial,
        'response_status': {name: body.response.status for name, body in
                            (('owner', o), ('other', x), ('anonymous', p), ('negative', n), ('control', c))
                            if body is not None},
        'leaked': [_entry(k, i) for k, i in ranked[:MAX_REPORTED]], 'leaked_count': len(leaked),
        'leak_weight': _score(leaked)[0], 'exposed_data_classes': classes,
        'controls': {'anonymous': p is not None, 'negative': n is not None, 'requester_control': c is not None},
        'volatile_ignored': sorted(set(o.volatile) | set(x.volatile))[:MAX_REPORTED],
        'needs': needs, 'reasons': reasons, 'limitations': list(LIMITATIONS)}
