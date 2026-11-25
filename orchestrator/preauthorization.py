"""Owner preauthorization for bounded, read-only HTTP exploration of a private laboratory.

Design only: the execution gate does not call this module. It decides whether one exact
command would fall inside a grant the owner approved in advance. Anything else keeps its
manual approval; this module never denies and never widens scope, command policy, profile
limits or worker admission, which all still apply afterwards.

A grant is bound to one engagement, its owner, scope, profile revision, credentials and
worker epoch. It names exact origins by private IP address. Bug Bounty engagements and any
engagement with a program policy can never use one. Usage is read from the durable journal,
so a restart cannot reset a limit, and once a stop condition occurs the grant stays stopped.
"""
from __future__ import annotations

import hashlib
import ipaddress
import json
import math
import re
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from typing import Literal
from urllib.parse import urlsplit

from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from orchestrator.investigation_frontier import ROLES, SAFE_PAIR, SAFE_PATH, command_for, unsafe

MAX_DURATION = timedelta(hours=8)
PATH = re.compile(r'/[A-Za-z0-9_./~-]*')
# Checked on the raw text: URL parsers silently drop tabs and newlines or rewrite characters.
RAW_URL = re.compile(r'[A-Za-z0-9:/._~?=\[\]-]{1,2000}')


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True, frozen=True)


class Origin(Strict):
    scheme: Literal['http', 'https']
    host: str = Field(max_length=45)
    port: int = Field(ge=1, le=65535)

    @field_validator('host')
    @classmethod
    def private_address(cls, value: str) -> str:
        address = ipaddress.ip_address(value)  # names could resolve elsewhere later
        if str(address) != value or not (address.is_private or address.is_loopback) or address.is_unspecified or address.is_multicast \
                or address.is_link_local or (address.is_reserved and not address.is_loopback) \
                or getattr(address, 'ipv4_mapped', None) is not None:  # a second spelling of the same host
            raise ValueError('Name a laboratory host by its canonical private IP address')
        return value

    @property
    def url(self) -> str:
        host = f'[{self.host}]' if ':' in self.host else self.host
        return f'{self.scheme}://{host}' + ('' if self.port == (443 if self.scheme == 'https' else 80) else f':{self.port}')


class Grant(Strict):
    version: Literal[1]
    kind: Literal['private_lab_read_only_http']
    id: str = Field(pattern=r'^[0-9a-f-]{36}$')
    session_id: str = Field(min_length=1, max_length=64)
    owner_id: str = Field(min_length=1, max_length=64)
    scope_digest: str = Field(pattern=r'^[0-9a-f]{64}$')
    profile_revision: int = Field(ge=1)
    auth_revision: int = Field(ge=0)
    worker_epoch: int = Field(ge=0)
    not_before: datetime
    expires_at: datetime
    origins: tuple[Origin, ...] = Field(min_length=1, max_length=8)
    allowed_paths: tuple[str, ...] = Field(default=('/',), min_length=1, max_length=32)
    excluded_paths: tuple[str, ...] = Field(default=(), max_length=64)
    # HEAD and every other method keep manual approval: mapping uses GET only.
    methods: tuple[Literal['GET'], ...] = ('GET',)
    max_requests: int = Field(ge=1, le=500)
    max_requests_per_minute: int = Field(ge=1, le=60)
    min_interval_seconds: float = Field(ge=0.5, le=60, allow_inf_nan=False)
    max_concurrency: Literal[1] = 1
    max_consecutive_failures: int = Field(ge=1, le=10)
    max_server_errors: int = Field(ge=1, le=20)
    reason: str = Field(min_length=10, max_length=500)

    @field_validator('allowed_paths', 'excluded_paths')
    @classmethod
    def canonical_paths(cls, values: tuple[str, ...]) -> tuple[str, ...]:
        for value in values:
            if not PATH.fullmatch(value) or '//' in value or any(part in {'.', '..'} for part in value.split('/')):
                raise ValueError('Paths must be unambiguous and absolute')
        return values

    @model_validator(mode='after')
    def bounded(self):
        if self.not_before.tzinfo is None or self.expires_at.tzinfo is None:
            raise ValueError('Times need a timezone')
        if not timedelta(0) < self.expires_at - self.not_before <= MAX_DURATION:
            raise ValueError('A grant lasts at most eight hours')
        if len(set(self.origins)) != len(self.origins):
            raise ValueError('Origins must be distinct')
        return self

    @property
    def digest(self) -> str:
        return hashlib.sha256(json.dumps(self.model_dump(mode='json'), sort_keys=True).encode()).hexdigest()

    def statement(self) -> str:
        """The exact sentence the owner approves. A changed grant needs a changed sentence."""
        return (f'I preauthorize up to {self.max_requests} anonymous GET requests to {", ".join(item.url for item in self.origins)} '
                f'between {self.not_before.isoformat()} and {self.expires_at.isoformat()}, at most {self.max_requests_per_minute} per minute, '
                f'excluding {", ".join(self.excluded_paths) or "nothing"} and every link that may change state. Grant {self.digest[:16]}.')


@dataclass(frozen=True)
class Use:
    """One command already approved under the grant, as the journal records it."""
    at: float
    state: Literal['active', 'succeeded', 'failed']
    http_status: int | None = None


@dataclass(frozen=True)
class Decision:
    outcome: Literal['automatic', 'wait', 'manual', 'stopped']
    reason: str
    wait_seconds: float = 0.0

    @property
    def automatic(self) -> bool:
        return self.outcome == 'automatic'


def stop_condition(grant: Grant, uses: list[Use]) -> str | None:
    """A condition that ends the grant for good. Derived from the whole journal, so it cannot be forgotten."""
    ordered = sorted(uses, key=lambda use: use.at)
    failures = errors = 0
    for use in ordered:
        if use.state == 'active':
            continue
        if use.http_status in {429, 503}:
            return 'target_asked_to_slow_down'
        errors += use.http_status is not None and use.http_status >= 500
        failures = failures + 1 if use.state == 'failed' or use.http_status is None else 0
        if failures >= grant.max_consecutive_failures:
            return 'consecutive_failures'
        if errors >= grant.max_server_errors:
            return 'server_errors'
    if len(ordered) >= grant.max_requests:
        return 'request_limit'
    return None


def within(path: str, prefix: str) -> bool:
    prefix = prefix.rstrip('/')
    return not prefix or path.lower() == prefix.lower() or path.lower().startswith(prefix.lower() + '/')


def request_of(command: str) -> str | None:
    """The URL of a command that is exactly one of ARIA's own anonymous mapping requests."""
    url = command.rsplit(' ', 1)[-1].strip("'")
    return url if any(command == command_for(url, role) for role in ROLES) else None


def evaluate(grant: Grant, command: str, context: dict, uses: list[Use], now: datetime) -> Decision:
    """Would this exact command be covered? Every doubt means a person decides, as today."""
    manual = lambda reason: Decision('manual', reason)
    scope = context.get('scope') if isinstance(context.get('scope'), dict) else {}
    profile = scope.get('engagement_profile') if isinstance(scope.get('engagement_profile'), dict) else {}
    if scope.get('mode') == 'bug_bounty' or 'program_policy' in scope:
        return manual('external_program_never_preauthorized')
    if profile.get('kind') != 'private_lab' or profile.get('integrity') != 'valid' or (profile.get('isolation') or {}).get('network_isolated') is not True:
        return manual('not_an_isolated_private_lab')
    if (context.get('session_id') != grant.session_id or context.get('owner_id') != grant.owner_id or context.get('scope_digest') != grant.scope_digest
            or profile.get('revision') != grant.profile_revision or context.get('auth_revision') != grant.auth_revision
            or context.get('worker_epoch') != grant.worker_epoch or context.get('worker_blocked')):
        return manual('engagement_changed')
    if context.get('revoked'):
        return manual('revoked_by_owner')
    if now.tzinfo is None or not grant.not_before <= now < grant.expires_at:
        return manual('outside_the_granted_time')
    stopped = stop_condition(grant, uses)
    if stopped:
        return Decision('stopped', stopped)
    url = request_of(command)
    if url is None:
        return manual('not_an_anonymous_mapping_request')
    if not RAW_URL.fullmatch(url):
        return manual('ambiguous_request')
    try:
        parts = urlsplit(url)
        port = parts.port or (443 if parts.scheme == 'https' else 80)
    except ValueError:
        return manual('ambiguous_request')
    origin = next((item for item in grant.origins if (item.scheme, item.host, item.port) == (parts.scheme, parts.hostname, port)), None)
    path = parts.path or '/'
    if origin is None or not url.startswith(origin.url + '/') or parts.username or parts.password or parts.fragment:
        return manual('origin_not_granted')
    if parts.query and not SAFE_PAIR.fullmatch(parts.query):
        return manual('ambiguous_request')
    if not SAFE_PATH.fullmatch(path) or '//' in path or any(part in {'.', '..'} for part in path.split('/')):
        return manual('ambiguous_request')
    if not any(within(path, prefix) for prefix in grant.allowed_paths):
        return manual('path_not_granted')
    if any(within(path, prefix) for prefix in grant.excluded_paths):
        return manual('path_excluded')
    if unsafe(path, parts.query):
        return manual('possible_state_change')
    stamp = now.timestamp()
    if any(use.state == 'active' for use in uses):
        return Decision('wait', 'concurrency_limit', grant.min_interval_seconds)
    if any(not math.isfinite(use.at) or use.at > stamp + 1 for use in uses):
        return manual('inconsistent_journal')
    last = max((use.at for use in uses), default=-math.inf)
    if stamp - last < grant.min_interval_seconds:
        return Decision('wait', 'pacing', round(grant.min_interval_seconds - (stamp - last), 3))
    recent = sorted(use.at for use in uses if stamp - use.at < 60)
    if len(recent) >= grant.max_requests_per_minute:
        return Decision('wait', 'rate_limit', round(60 - (stamp - recent[-grant.max_requests_per_minute]), 3))
    return Decision('automatic', 'within_grant')


def default_grant(**binding) -> Grant:
    """Conservative limits for a first laboratory day; the caller supplies the binding."""
    now = datetime.now(timezone.utc)
    return Grant(**{'version': 1, 'kind': 'private_lab_read_only_http', 'not_before': now, 'expires_at': now + timedelta(hours=2),
                    'max_requests': 200, 'max_requests_per_minute': 30, 'min_interval_seconds': 1.5, 'max_consecutive_failures': 5,
                    'max_server_errors': 5, 'reason': 'Bounded laboratory mapping', **binding})
