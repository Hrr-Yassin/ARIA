"""Resolve a retained-evidence review against owner-scoped, saved configuration."""
from __future__ import annotations

import ipaddress
import re
from collections import Counter
from datetime import datetime, timezone

from fastapi import HTTPException
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from config.settings import settings
from llm.provider_tariffs import valid_mission_model
from memory.access_scope import DEFENSIVE_ASSISTANCE
from memory.database_models import PentestSession, SessionStatus
from memory.engagement_profiles import SESSION_DEFAULT_LIMITS, stored_profile
from memory.team_tasks import digest, public

REVIEW_SCOPE = {"targets": [], "exclusions": [], "profile_required": True, "review_only": True}
PRIMARY_OBJECTIVE = "conversation-objective"
PROFILE_CUES = {
    "private_lab": r"\b(?:lab|laboratory|laboratoire)\b",
    "ctf": r"\b(?:ctf|capture the flag)\b",
    "authorized_pentest": r"\b(?:pentest|penetration test)\b",
    "bug_bounty": r"\bbug bounty\b",
    "audit": r"\baudit\b",
}
ASSET_CUE = re.compile(r"\b(?:registered|vm|virtual machine|target|cible|machine virtuelle)\b", re.I)
ASSET_LITERAL = re.compile(r"(?<![\w.-])(?:[\w-]+\.)+[\w-]+(?![\w-])")
DOCUMENT_SUFFIXES = frozenset({"csv", "har", "json", "log", "md", "pdf", "txt", "xml", "yaml", "yml", "zip"})
GENERIC_ASSET = re.compile(
    r"\b(?:the|my|our) (?:registered|saved) (?:lab )?(?:vm|virtual machine|target)[.!?]?$", re.I,
)
OBJECTIVE_CHANGE = re.compile(
    r"^(?:(?:please\s+)?(?:change|update|revise|set)\s+(?:the\s+|my\s+)?objective\s+(?:to\b|:)"
    r"|(?:new\s+)?objective\s*:|(?:nouvel\s+)?objectif\s*:)\s*(.*)$", re.I | re.S,
)
ASSET_CHOICE = re.compile(r"^(?:please\s+)?(?:use|choose|select|utiliser)\s+(.+)$", re.I)
ARCHIVE_INTEGRITY = re.compile(
    r"(?:please )?(?:verify|check|validate) (?:the )?integrity of (?:the |my |this |a )?"
    r"(?:(?:retained|saved|archived|http|har|backup) )*(?:archive|capture|har file)[.!?]?", re.I,
)
EVIDENCE_ONLY = frozenset({"review evidence only", "evidence only"})
STATUS_QUESTIONS = frozenset({"what is the status", "show progress", "what evidence is missing", "how is the review going"})
RECORD_INFO = frozenset({"state", "reference", "candidates"})


def requests_archive_integrity(objective: str) -> bool:
    return bool(ARCHIVE_INTEGRITY.fullmatch(" ".join(objective.split())))


def _matches(value: str, phrase: str) -> bool:
    return bool(phrase and re.search(r"(?<![\w.-])" + re.escape(phrase) + r"(?![\w-]|\.[\w.-])", value, re.I))


def _exact_assets(values: list[str]) -> set[str]:
    # A network declaration can describe the lab without naming a VM.
    return {item for item in values if isinstance(item, str) and item and "/" not in item and "*" not in item}


def _excluded(asset: str, exclusions: list[str]) -> bool:
    if asset in exclusions:
        return True
    try:
        address = ipaddress.ip_address(asset)
    except ValueError:
        return False
    for exclusion in exclusions:
        try:
            if address in ipaddress.ip_network(exclusion, strict=False):
                return True
        except ValueError:
            continue
    return False


def _saved_assets(session: PentestSession, now: datetime) -> list[dict]:
    scope = session.scope or {}
    profile = stored_profile(scope)
    if (not profile or profile.get("integrity") != "valid"
            or scope.get("review_only") or session.context_type == DEFENSIVE_ASSISTANCE):
        return []
    kind, revision = profile.get("kind"), profile.get("revision")
    if kind not in {"private_lab", "ctf", "authorized_pentest", "bug_bounty"} or type(revision) is not int:
        return []
    if (kind in {"ctf", "authorized_pentest"} and not profile.get("valid_until")
            or kind == "authorized_pentest" and not profile.get("valid_from")):
        return []
    try:
        if any(profile.get(key) and compare(datetime.fromisoformat(profile[key]))
               for key, compare in (("valid_from", lambda stamp: now < stamp),
                                    ("valid_until", lambda stamp: now >= stamp))):
            return []
    except (TypeError, ValueError):
        return []
    if kind == "bug_bounty":
        program = scope.get("program_policy") or {}
        if program.get("state") != "active" or program.get("snapshot_id") != profile.get("program_snapshot_id"):
            return []
    assets = _exact_assets(scope.get("targets") or []) & _exact_assets(profile.get("targets") or [])
    if kind == "private_lab":
        assets &= _exact_assets(profile.get("inventory") or [])
    exclusions = [*scope.get("exclusions", []), *profile.get("exclusions", [])]
    label = public(session.name).strip() if session.name else ""
    anchor = {"session_id": session.id, "profile": kind, "profile_revision": revision,
              "scope_digest": digest(scope), "source": "saved_scope_record",
              "model_sharing": profile.get("model_sharing", "deny")}
    return [{**anchor, "asset": asset, "label": label if len(assets) == 1 and label else asset}
            for asset in sorted(assets) if not _excluded(asset, exclusions)]


def _inventory(owner: str):
    return select(PentestSession).where(
        PentestSession.user_id == owner, PentestSession.status == SessionStatus.ACTIVE,
        PentestSession.scope["engagement_profile"]["kind"].as_string().is_not(None),
    )


async def resolve_asset(db: AsyncSession, owner: str, message: str, profile_hint: str | None, *,
                        choosing: bool = False) -> dict:
    """Associate only a current saved asset. The association never becomes session scope."""
    if choosing and message.casefold().rstrip(" .") in EVIDENCE_ONLY:
        return {"state": "evidence_only"}
    if choosing:
        match = ASSET_CHOICE.fullmatch(message.rstrip(" ."))
        message = match[1].strip() if match else message.strip().rstrip(".")
    now = datetime.now(timezone.utc)
    records = (await db.scalars(_inventory(owner).order_by(PentestSession.name, PentestSession.id))).all()
    assets = [asset for record in records for asset in _saved_assets(record, now)]
    literal = set()
    if choosing:
        matches = [asset for asset in assets if message.casefold() in {
            asset["label"].casefold(), asset["asset"], f'{asset["asset"]} from {asset["session_id"]}',
        }]
    else:
        matches = [asset for asset in assets if _matches(message, asset["asset"])
                   or (len(asset["label"]) > 3 and _matches(message, asset["label"]))]
        literal = {part.casefold() for part in ASSET_LITERAL.findall(message)
                   if part.rsplit(".", 1)[-1].lower() not in DOCUMENT_SUFFIXES}
        if matches and literal - {asset["asset"] for asset in matches}:
            return {"state": "target_needed"}
        if not matches and not literal and GENERIC_ASSET.search(message):
            matches = [asset for asset in assets if profile_hint is None or asset["profile"] == profile_hint]
    if len(matches) == 1:
        reference, = matches
        if profile_hint and profile_hint != reference["profile"]:
            return {"state": "profile_conflict"}
        return {"state": "ready", "reference": reference}
    if matches:
        counts = Counter(item["asset"] for item in matches)
        return {"state": "ambiguous", "candidates": [
            {"asset": item["asset"], "label": item["label"], "reply": "Use " + (
                f'{item["asset"]} from {item["session_id"]}' if counts[item["asset"]] > 1 else item["asset"]
            )} for item in matches[:6]
        ]}
    if choosing or ASSET_CUE.search(message) or literal:
        return {"state": "target_needed"}
    return {"state": "evidence_only"}


async def reference_current(db: AsyncSession, owner: str, reference: dict) -> bool:
    session = await db.scalar(_inventory(owner).where(PentestSession.id == reference["session_id"]))
    return bool(session and reference in _saved_assets(session, datetime.now(timezone.utc)))


async def require_reference_sharing(db: AsyncSession, owner: str, intake: dict | None) -> None:
    """A linked scope record may restrict sharing and never supplies consent."""
    reference = (intake or {}).get("reference")
    if reference and (reference.get("model_sharing") != "redacted_metadata"
                      or not await reference_current(db, owner, reference)):
        raise HTTPException(403, {
            "code": "model_provider_sharing_denied",
            "message": "The saved scope reference is stale or restricts sharing. You can continue reviewing evidence locally.",
        })


def profile_hint(message: str) -> str | None:
    matches = [kind for kind, pattern in PROFILE_CUES.items() if re.search(pattern, message, re.I)]
    primary = [kind for kind in matches if kind != "audit"]
    return primary[0] if len(primary) == 1 else "audit" if matches == ["audit"] else None


def defaults(resolution: dict, hint: str | None) -> dict:
    reference = resolution.get("reference")
    model = settings.OPENROUTER_MODEL
    return {
        "profile": reference["profile"] if reference else hint or "assistance",
        "profile_source": "saved_scope_record" if reference else "inferred_from_message" if hint else "session_default",
        "model_id": model if valid_mission_model(model) else None,
        "model_source": "server_configuration",
        "budget_microusd": SESSION_DEFAULT_LIMITS["max_cost_microusd"],
        "budget_source": "session_default",
    }


async def prepare(db: AsyncSession, owner: str, message: str, revision: int) -> dict:
    hint = profile_hint(message)
    resolution = await resolve_asset(db, owner, message, hint)
    return {
        **resolution, "defaults": defaults(resolution, hint), "profile_hint": hint, "revision": revision,
        "intent": "retained_evidence_review", "intent_source": "workspace", "confirmed_revision": None,
    }


def objective_revision(message: str) -> str | None:
    match = OBJECTIVE_CHANGE.fullmatch(message)
    return match[1].strip() if match else None
