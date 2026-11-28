"""Conservative comparison of retained, scoped HTTP captures."""
import base64
from datetime import datetime, timezone
import hashlib
import hmac
import json
from urllib.parse import urlsplit

from fastapi import HTTPException

from security.http_messages import response_metadata

LOOKBACK = 16
COMPARISON_SECONDS = 60


def query_identity(url, query):
    # Preserve order, duplicates, separators, blank values and wire spelling.
    # Servers can interpret encoded characters and repeated keys differently.
    return [part.partition('=') for part in query.split('&')] if '?' in url else None


def normalize(source, observed_at, *, scope_digest, evidence_id, capture_digest, secret):
    """Keep only comparison identifiers and response metadata, never request contents."""
    if observed_at is None or observed_at.utcoffset() is None:
        return None
    parts = urlsplit(source['url'])
    if parts.scheme not in {'http', 'https'} or not parts.hostname or parts.fragment:
        return None
    raw = base64.b64decode(source['request_b64'], validate=True)
    response = base64.b64decode(source['response_b64'], validate=True)
    head, separator, body = raw.partition(b'\r\n\r\n')
    method = head.split(b' ', 1)[0].decode('ascii')
    query = query_identity(source['url'], parts.query)
    if not separator or body or method not in {'GET', 'HEAD'} or (query is not None and method != 'GET'):
        return None
    meta = response_metadata(response, method)
    status = meta['response_status']
    if status is None:
        return None
    auth_headers = [line for line in head.split(b'\r\n')[1:]
                    if line.partition(b':')[0].lower() in {b'authorization', b'cookie', b'x-api-key'}]
    auth_key = (hmac.new(secret, b'\r\n'.join(auth_headers), hashlib.sha256).hexdigest()
                if auth_headers else 'no_auth_headers_observed')
    endpoint = f'{parts.scheme}://{parts.hostname.lower()}:{parts.port or (443 if parts.scheme == "https" else 80)}{parts.path or "/"}'
    return {
        'scope': scope_digest, 'evidence_id': evidence_id, 'capture_digest': capture_digest,
        'endpoint_key': hmac.new(secret, endpoint.encode(), hashlib.sha256).hexdigest(),
        'method': method, 'request_key': hmac.new(secret, raw, hashlib.sha256).hexdigest(),
        'auth_key': auth_key,
        'query_key': hmac.new(secret, json.dumps(query).encode(), hashlib.sha256).hexdigest() if query is not None else None,
        'observed_at': observed_at.astimezone(timezone.utc).isoformat(), 'status': status,
    }


def classify(left, right):
    """Only an exact request context and close, known times can justify a candidate."""
    if not left or not right:
        return 'incomparable'
    for key in ('scope', 'endpoint_key', 'method'):
        if left.get(key) is None or left[key] != right.get(key):
            return 'incomparable'
    if left.get('capture_digest') and left['capture_digest'] == right.get('capture_digest'):
        return 'duplicate'
    if not left.get('request_key') or not right.get('request_key'):
        return 'incomparable'
    if left.get('query_key') != right.get('query_key'):
        return 'request_parameters_differ'
    if left['request_key'] != right['request_key']:
        if left.get('auth_key') and right.get('auth_key') and left['auth_key'] != right['auth_key']:
            return 'captured_auth_context_differs'
        return 'request_context_differs'
    try:
        left_time = datetime.fromisoformat(left['observed_at'])
        right_time = datetime.fromisoformat(right['observed_at'])
        if left_time.utcoffset() is None or right_time.utcoffset() is None:
            return 'incomparable'
        difference = abs((right_time - left_time).total_seconds())
    except (KeyError, ValueError, TypeError):
        return 'incomparable'
    a, b = left.get('status'), right.get('status')
    if a is None or b is None:
        return 'incomparable'
    if a == b:
        return 'consistent_status'
    if difference > COMPARISON_SECONDS:
        return 'temporal_difference'
    if {a, b} & {401, 403} and (200 <= a < 300 or 200 <= b < 300):
        return 'candidate'
    return 'ambiguous_status_difference'


def compare(left, right):
    outcome = classify(left, right)
    explanations = {
        'duplicate': 'Both references identify the same retained capture.',
        'candidate': 'The same captured request returned success and access denial within 60 seconds.',
        'request_parameters_differ': 'The captured query parameters differ in value, multiplicity, order or wire encoding.',
        'request_context_differs': 'Captured request bytes differ. Identity, session or other request context may differ.',
        'captured_auth_context_differs': 'Captured authentication or session headers differ. The actual identity or role is unverified.',
        'temporal_difference': 'The observations fall outside the 60-second comparison window.',
        'ambiguous_status_difference': 'The status difference does not distinguish a security conflict from normal behavior.',
        'incomparable': 'The observations lack matching scope, endpoint, method or required context.',
        'consistent_status': 'The same captured request returned the same status.',
    }
    return {'outcome': outcome, 'reason': explanations[outcome], 'evidence_references': [
        record['evidence_id'] for record in (left, right) if record and record.get('evidence_id')]}


def burp_context(data, observed_at, scope, evidence_id):
    """Revalidate the sealed source and bind normalization to its cataloged digest."""
    from config.settings import settings
    from memory.burp_community import inspect_pair, original
    from memory.team_tasks import digest
    from cryptography.fernet import InvalidToken

    if observed_at is None:
        return None
    try:
        source = original(data)
        pair = inspect_pair(source['url'], source['request_b64'], source['response_b64'], scope, retained_only=True)
        if pair['digest'] == data['digest']:
            context = normalize(source, observed_at, scope_digest=digest(scope), evidence_id=evidence_id,
                                capture_digest=pair['digest'], secret=settings.SECRET_KEY.encode())
            if context:
                context['source_revision'] = hashlib.sha256(data['protected_original'].encode()).hexdigest()
            return context
    except (HTTPException, InvalidToken, KeyError, TypeError, ValueError):
        return None
    return None


def retained_capture(data, capture_digest, source_revision):
    if (not isinstance(data, dict) or data.get('digest') != capture_digest
            or not isinstance(data.get('protected_original'), str) or data.get('retention_expired')
            or hashlib.sha256(data['protected_original'].encode()).hexdigest() != source_revision):
        return False
    expiry = data.get('retention_expires_at')
    if expiry is None:
        return True
    try:
        return datetime.fromisoformat(expiry) > datetime.now(timezone.utc)
    except (TypeError, ValueError):
        return False
