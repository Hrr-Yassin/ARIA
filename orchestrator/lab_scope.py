"""Lab/CTF scope detection shared by the orchestrator policy and the worker gate.

Lab and CTF engagements run against owner-controlled, isolated environments.
They deliberately relax the review gate so the full reviewed tool catalog can be
planned and executed without per-command approval, while every other boundary
(explicit scope targets, exclusions, worker network ceiling, ports, container
isolation, evidence recording) still applies. Bug Bounty and authorized-pentest
engagements are never considered lab mode: a reviewed program policy or a signed
authorization keeps its stricter gate.

Detection accepts either an explicit ``mode``/``attack_mode`` marker on the scope
or the stored authorization profile kind, so legacy sessions and profiled
engagements behave the same.
"""
from __future__ import annotations

_LAB_MODES = {'lab', 'ctf', 'private_lab'}
_LAB_PROFILE_KINDS = {'private_lab', 'ctf'}


def _profile_kind(scope: dict) -> str:
    profile = scope.get('engagement_profile') if isinstance(scope, dict) else None
    if isinstance(profile, dict):
        kind = profile.get('kind')
        if isinstance(kind, str):
            return kind
    return ''


def is_lab_scope(scope) -> bool:
    """True when the engagement is a lab/CTF environment that uses the relaxed gate.

    A bug bounty scope (``mode == 'bug_bounty'`` or any ``program_policy``) or an
    authorized-pentest profile is never lab mode, even if a caller also supplies a
    lab-looking marker; the stricter gate wins.
    """
    if not isinstance(scope, dict):
        return False
    if scope.get('program_policy') is not None:
        return False
    kind = _profile_kind(scope)
    if kind in {'bug_bounty', 'authorized_pentest'}:
        return False
    mode = scope.get('mode', scope.get('attack_mode', ''))
    if isinstance(mode, str) and mode.lower() in _LAB_MODES:
        return True
    return kind in _LAB_PROFILE_KINDS
