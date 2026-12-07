"""Owner-bound defensive reasoning on the existing PostgreSQL team ledger."""
from __future__ import annotations

import hashlib
import json
import uuid
from collections.abc import Awaitable, Callable, Iterator, Sequence
from datetime import datetime, timezone
from typing import Annotated, Any, Literal

from fastapi import HTTPException
from pydantic import Field, StringConstraints, model_validator
from sqlalchemy import Integer, String, Text, cast, delete, func, literal_column, select
from sqlalchemy.dialects.postgresql import ARRAY, JSONB, array
from sqlalchemy.ext.asyncio import AsyncSession

from config.settings import settings
from llm.planner_errors import public_error
from memory.access_scope import DEFENSIVE_ASSISTANCE
from memory.database_models import ChatLog, DecisionLog, MissionReviewJob, PentestSession, async_session
from memory import mission_context
from memory.mission_documents import (MAX_DOCUMENTS, MAX_PASSAGE_REFERENCES, DocumentInput, PassageReference,
                                      document_details, document_preview, redacted_document, resolve_passage,
                                      retain_document, search_passages)
from memory.program_policy import owned_engagement
from memory.team_tasks import Strict, digest, evidence_id, public, team_store
from memory.traffic_observations import HAR_SOURCE, har_metadata_content, inspect_har_seal
from security.har import HAR_CAPTURE_TYPE

COLLECTION = "mission_cognition"
ENTITY = "current"
COGNITION_EVENT = "mission_cognition_event"
OPEN_EVIDENCE_CONFLICTS = ("pending", "needs_more_evidence")
MAX_PLAN_CONFLICTS = 32
MAX_PLAN_REFERENCES = 64
MAX_PLAN_HYPOTHESES = 8
MAX_HYPOTHESIS_CANDIDATES = 16
MAX_PLANNING_EVIDENCE = 128
DISCUSSION_LIMIT = 30
GRAPH_LIMIT = 100
MAX_CONTEXT_BYTES = 32_000

ShortText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=500)]
LongText = Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=4000)]
Identifier = Annotated[str, Field(pattern=r"^[A-Za-z0-9_.:-]{1,100}$")]
Role = Literal["planner", "investigator", "reviewer"]
GraphKind = Literal["asset", "reasoning", "evidence"]


class MissionConfiguration(Strict):
    model_id: Annotated[str, Field(pattern=r"^[a-zA-Z0-9_.-]+/[a-zA-Z0-9_.:-]+$", max_length=150)]
    budget_microusd: int = Field(strict=True, ge=0, le=100_000_000)
    profile: Literal["private_lab", "ctf", "authorized_pentest", "bug_bounty", "audit", "assistance"]


class Context(Strict):
    description: LongText
    language: Literal["en", "fr"]
    intended_use: ShortText | None = None
    known_facts: list[ShortText] = Field(default_factory=list, max_length=12)
    unknowns: list[ShortText] = Field(default_factory=list, max_length=12)
    restrictions: list[ShortText] = Field(default_factory=list, max_length=12)
    success_criteria: list[ShortText] = Field(default_factory=list, max_length=12)
    evidence_references: list[Identifier] = Field(default_factory=list, max_length=20)
    document_references: list[uuid.UUID] = Field(default_factory=list, max_length=MAX_DOCUMENTS)
    document_passages: list[PassageReference] = Field(default_factory=list, max_length=MAX_PASSAGE_REFERENCES)


class Criterion(Strict):
    id: Identifier
    statement: ShortText
    check: Literal["human_review", "retained_har_integrity"] = "human_review"
    evidence_references: list[Identifier] = Field(default_factory=list, max_length=20)

    @model_validator(mode="after")
    def requested_artifacts(self) -> Criterion:
        if self.check == "retained_har_integrity" and not self.evidence_references:
            raise ValueError("A retained HAR integrity check requires a catalog reference")
        return self


class Objective(Strict):
    id: Identifier
    title: ShortText
    criteria: list[Criterion] = Field(min_length=1, max_length=12)
    dependencies: list[Identifier] = Field(default_factory=list, max_length=16)

    @model_validator(mode="after")
    def distinct_criteria(self) -> Objective:
        if len({criterion.id for criterion in self.criteria}) != len(self.criteria):
            raise ValueError("Criterion identities must be distinct")
        return self


class Mutation(Strict):
    request_id: uuid.UUID
    expected_revision: int = Field(strict=True, ge=0)


class Configure(Mutation):
    type: Literal["configure"]
    configuration: MissionConfiguration


class UpdateContext(Mutation):
    type: Literal["context_updated"]
    context: Context


class ReviseObjective(Mutation):
    type: Literal["objective_revised"]
    objective: Objective


class CheckObjective(Mutation):
    type: Literal["objective_checked"]
    objective_id: Identifier


class QueueObjectiveCheck(Mutation):
    type: Literal["objective_check_requested"]
    objective_id: Identifier


class CheckArchiveIntegrity(Mutation):
    type: Literal["archive_integrity_requested"]
    capture_id: uuid.UUID


class Discussion(Mutation):
    type: Literal["discussion_added"]
    text: LongText


class ConversationMessage(Mutation):
    type: Literal["conversation_message"]
    text: LongText


class StartConversationReview(Mutation):
    type: Literal["conversation_review_started"]


class Lifecycle(Mutation):
    type: Literal["mission_paused", "mission_resumed", "mission_cancelled", "mission_completed", "mission_reopened"]


class ReviewDecision(Mutation):
    type: Literal["review_decided"]
    review_id: Identifier
    decision: Literal["approved", "rejected", "revision_requested"]
    reason: ShortText | None = None


class PrepareReviewPlan(Mutation):
    type: Literal["review_plan_prepared"]


class ReconcileAnalysis(Mutation):
    type: Literal["analysis_reconciled"]
    analysis_request_id: uuid.UUID


QuoteIndex = Annotated[int, Field(strict=True, ge=0)]


class AdoptAnalysisObjective(Mutation):
    type: Literal["analysis_objective_adopted"]
    analysis_request_id: uuid.UUID
    role: Role
    objective_index: QuoteIndex
    criterion_indices: list[QuoteIndex] = Field(default_factory=list, max_length=5)


MissionMutation = Annotated[
    Configure | UpdateContext | ReviseObjective | CheckObjective | QueueObjectiveCheck | Discussion | Lifecycle |
    ReviewDecision | PrepareReviewPlan | ReconcileAnalysis | ConversationMessage | StartConversationReview |
    AdoptAnalysisObjective | CheckArchiveIntegrity,
    Field(discriminator="type"),
]


class ProposedReview(Strict):
    id: Identifier
    purpose: ShortText
    dependencies: list[Identifier] = Field(default_factory=list, max_length=12)
    evidence_references: list[Identifier] = Field(default_factory=list, max_length=12)
    completion_criteria: list[ShortText] = Field(min_length=1, max_length=6)


class Hypothesis(Strict):
    text: ShortText
    evidence_references: list[Identifier] = Field(default_factory=list, max_length=12)


class Analysis(Strict):
    role: Role
    model_id: str
    summary: LongText
    hypotheses: list[Hypothesis] = Field(default_factory=list, max_length=12)
    uncertainties: list[ShortText] = Field(default_factory=list, max_length=12)
    proposed_reviews: list[ProposedReview] = Field(default_factory=list, max_length=12)
    extraction: dict[str, Any] | None = None


class PassageAnalysis(Strict):
    role: Role
    model_id: str
    spans: dict[str, Any]


class LocalReviewTask(Strict):
    id: Identifier
    kind: Literal["review_retained_evidence", "clarify_record", "resolve_evidence_integrity", "compare_evidence_conflict"]
    objective_id: Identifier
    purpose: ShortText
    dependencies: list[Identifier] = Field(max_length=16)
    evidence_references: list[Identifier] = Field(max_length=MAX_PLAN_REFERENCES)
    criterion_ids: list[Identifier] = Field(max_length=12)
    reasoning_references: list[Identifier] = Field(default_factory=list, max_length=MAX_PLAN_HYPOTHESES)
    status: Literal["awaiting_review", "approved", "rejected", "revision_requested"] = "awaiting_review"


def _fresh(sid: str) -> dict:
    return {
        "session_id": sid, "revision": 0, "generation": 0, "status": "draft",
        "context": None, "configuration": None, "objectives": [],
        "analyses": {}, "analysis_request": None, "review_plan": None,
    }


def _role_analyses(snapshot: dict) -> dict[Role, dict]:
    if "analyses" in snapshot:
        return snapshot["analyses"]
    legacy = snapshot.get("last_analysis")
    return {legacy["role"]: legacy} if legacy else {}


def _derived(request_id: uuid.UUID, phase: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-mission-cognition:{request_id}:{phase}"))


def _request_event_id(sid: str, request_key: str) -> str:
    return str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-team:{sid}:mission-cognition:{request_key}"))


def _check_references(refs: list[str], evidence: dict) -> None:
    if len(set(refs)) != len(refs) or any(ref not in evidence for ref in refs):
        raise HTTPException(422, "References must name distinct evidence in this mission")


def _check_dependencies(items: list[dict]) -> None:
    by_id = {item["id"]: item["dependencies"] for item in items}
    if len(by_id) != len(items):
        raise HTTPException(422, "Plan identities must be distinct")
    visited: set[str] = set()
    visiting: set[str] = set()

    def visit(identity: str) -> None:
        if identity in visiting:
            raise HTTPException(422, "Dependencies contain a cycle")
        if identity in visited:
            return
        if identity not in by_id:
            raise HTTPException(422, "Dependencies must exist in this plan")
        dependencies = by_id[identity]
        if len(dependencies) != len(set(dependencies)):
            raise HTTPException(422, "Dependencies must be distinct")
        visiting.add(identity)
        for dep in dependencies:
            visit(dep)
        visiting.remove(identity)
        visited.add(identity)

    for identity in by_id:
        visit(identity)


def _event(event: dict, sid: str) -> dict:
    payload = event["data"]
    return {
        "id": event["id"], "schema_version": 1, "mission_id": sid,
        "sequence": event["sequence"], "revision": payload["revision"],
        "type": payload["type"], "timestamp": event["timestamp"],
        "origin": payload["origin"], "correlation_id": payload["correlation_id"],
        "data": payload["change"],
    }


def _query(sid: str, owner: str, *, cognition: bool = False):
    metadata = DecisionLog.metadata_
    collection = literal_column("(decision_logs.metadata ->> 'collection')", type_=String())
    sequence = literal_column("((decision_logs.metadata ->> 'sequence')::integer)", type_=Integer())
    query = select(metadata).where(
        DecisionLog.session_id == sid, DecisionLog.user_id == owner,
        DecisionLog.decision_type == literal_column(f"'{COGNITION_EVENT if cognition else 'team_event'}'"),
    )
    return query, collection, sequence


async def _stored_event_data(db: AsyncSession, sid: str, owner: str, request: str) -> dict:
    query, collection, _ = _query(sid, owner, cognition=True)
    event = await db.scalar(query.where(DecisionLog.id == _request_event_id(sid, request), collection == COLLECTION))
    return (event or {}).get("data", {})


async def _latest_records(db: AsyncSession, sid: str, owner: str, name: str, limit: int, *,
                          internal_reviews: bool = False, identities: set[str] | None = None,
                          open_conflicts_for: set[str] | None = None,
                          open_hypotheses_for: set[str] | None = None) -> list[dict]:
    query, collection, sequence = _query(sid, owner)
    metadata = DecisionLog.metadata_
    data = metadata[("data",)]
    query = query.with_only_columns(data.label("data"), sequence.label("sequence"), func.row_number().over(
        partition_by=metadata[("entity_id",)].as_string(), order_by=sequence.desc(),
    ).label("revision_rank")).where(collection == name)
    if internal_reviews:
        query = query.where(metadata[("data", "internal_review")].as_string().in_(("analyze", "challenge")))
    if identities is not None:
        query = query.where(metadata[("entity_id",)].as_string().in_(identities))
    if open_conflicts_for is not None:
        # Disposition revisions preserve the evidence references of the original conflict.
        refs = cast(metadata[("data", "evidence_references")], JSONB)
        query = query.where(refs.has_any(cast(array(sorted(open_conflicts_for)), ARRAY(Text))))
    ranked = query.subquery()
    latest = select(ranked.c.data).where(ranked.c.revision_rank == 1)
    if open_conflicts_for is not None:
        latest = latest.where(ranked.c.data["disposition"].as_string().in_(OPEN_EVIDENCE_CONFLICTS))
    if open_hypotheses_for is not None:
        # Filter after the latest revision is selected so a closed claim cannot reappear.
        supporting = cast(ranked.c.data["supporting_evidence"], JSONB)
        latest = latest.where(
            ranked.c.data["state"].as_string().in_(("OBSERVED", "HYPOTHESIZED", "PLANNED", "TESTED", "INCONCLUSIVE")),
            supporting.has_any(cast(array(sorted(open_hypotheses_for)), ARRAY(Text))),
        )
    return list((await db.scalars(latest.order_by(ranked.c.sequence.desc()).limit(limit))).all())


async def _referenced_evidence(db: AsyncSession, sid: str, owner: str, references: set[str]) -> dict[str, dict]:
    if not references:
        return {}
    records = await _latest_records(db, sid, owner, "evidence", len(references), identities=references)
    return {record["id"]: record for record in records}


def _node(identity: str, kind: str, label: str, provenance: str, state: str, revision: int | None,
          references: list[str] | None = None, **details) -> dict:
    return {"id": identity, "kind": kind, "label": label[:500], "provenance": provenance,
            "state": state, "revision": revision, "evidence_references": references or [], **details}


def _id(kind: str, identity: str) -> str:
    return f"{kind}:{identity}"


def _edge(source: str, target: str, relation: str) -> dict:
    return {"source": source, "target": target, "relation": relation}


def _graph(kind: GraphKind, nodes: list[dict], edges: list[dict], limit: int) -> dict:
    # A truncated response only exposes relationships whose endpoints were returned.
    identities = {node["id"] for node in nodes[:limit]}
    filtered_edges = [edge for edge in edges if {edge["source"], edge["target"]} <= identities]
    return public({"kind": kind, "nodes": nodes[:limit], "edges": filtered_edges[:limit * 4],
                   "truncated": len(nodes) > limit or len(filtered_edges) > limit * 4})


def _integrity_refs(objectives: list[dict]) -> set[str]:
    return {ref for goal in objectives for criterion in goal["criteria"]
            if criterion.get("check") == "retained_har_integrity" for ref in criterion["evidence_references"]}


def _validate_objectives(objectives: list[dict]) -> None:
    if len(objectives) > 20:
        raise HTTPException(422, "Mission objective limit reached")
    _check_dependencies(objectives)
    if len(_integrity_refs(objectives)) > 32:
        raise HTTPException(422, "A mission can check integrity of up to 32 catalog references")


async def _har_integrity_states(db: AsyncSession, sid: str, refs: set[str], evidence: dict) -> dict:
    entries = {ref: evidence[ref] for ref in refs if ref in evidence and evidence[ref].get("provenance") == HAR_SOURCE}
    source_ids = {entry["source_id"] for entry in entries.values()}
    rows = {}
    if source_ids:
        query = select(ChatLog).where(ChatLog.session_id == sid, ChatLog.role == "tool_output",
                                     ChatLog.msg_type == HAR_CAPTURE_TYPE, ChatLog.id.in_(source_ids))
        rows = {row.id: row for row in (await db.scalars(query)).all()}
    statuses = dict.fromkeys(refs, "blocked")
    for ref, entry in entries.items():
        row = rows.get(entry["source_id"])
        if row is None:
            continue
        metadata = row.data if isinstance(row.data, dict) else {}
        summary = metadata.get("summary")
        if (hashlib.sha256(row.content.encode()).hexdigest() != entry["hashes"].get("content_sha256")
                or metadata.get("source") not in (None, HAR_SOURCE)
                or (isinstance(summary, dict) and row.content != har_metadata_content(row.id, summary))):
            statuses[ref] = "contradicted"
        elif metadata.get("source") == HAR_SOURCE:
            statuses[ref], _ = inspect_har_seal(sid, row.id, summary, metadata.get("sealed_inspection"))
    return statuses


def _aggregate(statuses: list[str]) -> str:
    if "contradicted" in statuses:
        return "contradicted"
    if statuses and all(status == "verified" for status in statuses):
        return "verified"
    if any(status in {"verified", "partially_verified"} for status in statuses):
        return "partially_verified"
    return "blocked" if "blocked" in statuses else "unconfirmed"


def _assessment(objective: dict, integrity: dict) -> list[dict]:
    return [
        {"id": item["id"], "check": item.get("check", "human_review"),
         "status": _aggregate([integrity[ref] for ref in item["evidence_references"]])
             if item.get("check") == "retained_har_integrity" else "unconfirmed",
         "evidence_references": item["evidence_references"]}
        for item in objective["criteria"]
    ]


def _project_objectives(objectives: list[dict], integrity: dict | None = None) -> list[dict]:
    indexed = {goal["id"]: goal for goal in objectives}
    statuses: dict[str, str] = {}
    results = {}

    def status(identity: str) -> str:
        if identity not in statuses:
            goal = indexed[identity]
            if "assessment" not in goal:
                statuses[identity] = "unconfirmed"
                return statuses[identity]
            assessed = _assessment(goal, integrity) if integrity is not None else goal["assessment"]
            results[identity] = assessed
            statuses[identity] = _aggregate([*(item["status"] for item in assessed),
                                             *(status(dep) for dep in goal["dependencies"])])
        return statuses[identity]

    return [{**item, "status": status(item["id"]),
             **({"assessment": results[item["id"]]} if item["id"] in results else {})}
            for item in objectives]


def _review_inputs(snapshot: dict) -> dict[str, list[str]]:
    shared = snapshot["context"].get("evidence_references", [])
    return {
        goal["id"]: list(dict.fromkeys(
            ref for criterion in goal["criteria"] for ref in criterion["evidence_references"]
        )) or shared
        for goal in snapshot["objectives"]
    }


def _plan_fingerprint(snapshot: dict, references: set[str], evidence: dict, source_states: dict,
                      conflicts: dict, reasoning: dict | None = None) -> str:
    inputs = {
        "context_revision": snapshot["context"]["revision"],
        "objectives": {item["id"]: item["revision"] for item in snapshot["objectives"]},
        "evidence": {ref: digest(evidence[ref]) if ref in evidence else None for ref in sorted(references)},
    }
    if source_states:
        inputs["source_states"] = source_states
    if conflicts["items"]:
        inputs["evidence_conflicts"] = conflicts
    if reasoning is not None:
        inputs["reasoning_context"] = reasoning
    return digest(inputs)


def _plan_integrity_refs(references: set[str], evidence: dict) -> set[str]:
    return {ref for ref in references if ref not in evidence or evidence[ref].get("provenance") == HAR_SOURCE}


async def _plan_source_states(db: AsyncSession, sid: str, references: set[str], evidence: dict) -> dict:
    return await _har_integrity_states(db, sid, _plan_integrity_refs(references, evidence), evidence)


def _source_changes(previous: dict, current: dict) -> list[dict]:
    return [
        {"evidence_reference": ref, "previous_status": previous.get(ref, "unknown"),
         "current_status": current.get(ref, "unknown")}
        for ref in sorted(previous.keys() | current.keys())
        if previous.get(ref) != current.get(ref)
    ]


async def _open_plan_conflicts(db: AsyncSession, sid: str, owner: str, references: set[str]) -> dict:
    rows = (await _latest_records(db, sid, owner, "evidence_conflicts", MAX_PLAN_CONFLICTS + 1,
                                  open_conflicts_for=references) if references else [])
    return {"items": {row["id"]: {"revision": row["revision"], "disposition": row["disposition"],
                                 "evidence_references": row["evidence_references"],
                                 "cited_references": sorted(references.intersection(row["evidence_references"]))}
                      for row in rows[:MAX_PLAN_CONFLICTS]}, "truncated": len(rows) > MAX_PLAN_CONFLICTS}


async def _planning_hypotheses(db: AsyncSession, sid: str, owner: str, references: set[str],
                               evidence: dict, states: dict) -> dict:
    from memory.research import hypothesis_current, model_current

    # Invalid cited evidence remains in the plan as a repair input, without supplying reasoning.
    anchors = (references & evidence.keys()) - {ref for ref, status in states.items() if status != "verified"}
    result = {"items": {}, "truncated": False}
    if not anchors:
        return result
    candidates = await _latest_records(db, sid, owner, "research_hypotheses", MAX_HYPOTHESIS_CANDIDATES + 1,
                                       open_hypotheses_for=anchors)
    if not candidates:
        return result
    mission = await owned_engagement(db, sid, owner, read_only=True)
    scope = mission.scope or {}
    models = await _latest_records(db, sid, owner, "research_models", 1, identities={"application"})
    model = models[0] if models else {}
    backing = set(model.get("evidence_snapshot", {}))
    if len(backing) > MAX_PLANNING_EVIDENCE:
        return {**result, "truncated": True}
    result["truncated"] = len(candidates) > MAX_HYPOTHESIS_CANDIDATES
    fitting = []
    for item in candidates[:MAX_HYPOTHESIS_CANDIDATES]:
        support = set(item.get("evidence_snapshot") or {})
        if len(backing | support) > MAX_PLANNING_EVIDENCE:
            result["truncated"] = True
            continue
        backing.update(support)
        fitting.append(item)
    retained = {**evidence, **await _referenced_evidence(db, sid, owner, backing - evidence.keys())}
    if not model_current(model, retained, scope):
        return result
    integrity = {**states, **await _plan_source_states(db, sid, backing - states.keys(), retained)}
    bad_sources = {ref for ref, status in integrity.items() if status != "verified"}
    if bad_sources.intersection(model.get("evidence_snapshot", {})):
        return result
    for item in fitting:
        if not hypothesis_current(item, model, retained, scope) or bad_sources.intersection(item["evidence_snapshot"]):
            continue
        if len(result["items"]) == MAX_PLAN_HYPOTHESES:
            result["truncated"] = True
            break
        identity = _id("hypothesis", item["id"])
        result["items"][identity] = {
            "label": item["title"][:120], "revision": item["revision"], "state": "unconfirmed",
            "provenance": "research_ledger",
            "evidence_references": sorted(anchors.intersection(item["supporting_evidence"])),
        }
    return result


async def _current_plan_basis(db: AsyncSession, sid: str, owner: str, snapshot: dict, references: set[str],
                              evidence: dict, *, include_reasoning: bool,
                              states: dict | None = None) -> tuple[str, dict, dict, dict | None]:
    if states is None:
        states = await _plan_source_states(db, sid, references, evidence)
    conflicts = await _open_plan_conflicts(db, sid, owner, references)
    reasoning = await _planning_hypotheses(db, sid, owner, references, evidence, states) if include_reasoning else None
    return _plan_fingerprint(snapshot, references, evidence, states, conflicts, reasoning), states, conflicts, reasoning


async def _make_review_plan(db: AsyncSession, sid: str, owner: str, snapshot: dict) -> dict:
    if not snapshot["context"] or not snapshot["objectives"]:
        raise HTTPException(409, "Save the mission brief and at least one objective before preparing a review plan")
    inputs = _review_inputs(snapshot)
    references = {ref for refs in inputs.values() for ref in refs}
    if len(references) > MAX_PLAN_REFERENCES:
        raise HTTPException(422, f"A review plan can cite up to {MAX_PLAN_REFERENCES} catalog references")
    evidence = await _referenced_evidence(db, sid, owner, references)
    fingerprint, source_states, conflicts, reasoning = await _current_plan_basis(
        db, sid, owner, snapshot, references, evidence, include_reasoning=True,
    )
    previous = snapshot.get("review_plan") or {}
    previous_basis = (fingerprint if "reasoning_context" in previous
                      else _plan_fingerprint(snapshot, references, evidence, source_states, conflicts))
    if previous.get("status") == "current" and previous.get("fingerprint") == previous_basis:
        raise HTTPException(409, "This review plan already matches the saved inputs")
    namespace = uuid.uuid5(uuid.NAMESPACE_URL, f"aria-local-review-plan:{sid}:{snapshot['revision']}")
    task_ids = {goal["id"]: f"local-review-{uuid.uuid5(namespace, goal['id'])}" for goal in snapshot["objectives"]}
    french = snapshot["context"]["language"] == "fr"
    review_text = "Examiner les preuves conservées" if french else "Review retained evidence"
    hypothesis_text = ("Comparer les preuves aux hypothèses conservées" if french
                       else "Compare retained evidence with related hypotheses")
    clarify_text = "Préciser les preuves requises" if french else "Clarify the required evidence"
    repair_text = "Examiner l’intégrité de la source" if french else "Investigate the retained source integrity"
    compare_text = "Comparer les observations conservées" if french else "Compare the conflicting retained observations"
    disputed = {ref for conflict in conflicts["items"].values() for ref in conflict["cited_references"]}
    tasks = []
    for goal in snapshot["objectives"]:
        goal_id = goal["id"]
        refs = inputs[goal_id]
        linked = [identity for identity, record in reasoning["items"].items()
                  if set(refs).intersection(record["evidence_references"])]
        kind, purpose = "clarify_record", clarify_text
        if refs:
            kind, purpose = "review_retained_evidence", hypothesis_text if linked else review_text
        if disputed.intersection(refs):
            kind, purpose = "compare_evidence_conflict", compare_text
        if any(source_states.get(ref) in {"contradicted", "blocked"} for ref in refs):
            kind, purpose = "resolve_evidence_integrity", repair_text
        tasks.append(LocalReviewTask(
            id=task_ids[goal_id], kind=kind, purpose=purpose, objective_id=goal_id,
            dependencies=[task_ids[ref] for ref in goal["dependencies"]], evidence_references=refs,
            criterion_ids=[item["id"] for item in goal["criteria"]], reasoning_references=linked,
        ).model_dump())
    _check_dependencies(tasks)
    basis = {"context_revision": snapshot["context"]["revision"],
             "objectives": {goal["id"]: goal["revision"] for goal in snapshot["objectives"]}}
    reflection = None
    if previous:
        prior_basis = previous.get("basis", basis)
        reflection = {
            "previous_plan_id": previous["id"],
            "context_changed": prior_basis["context_revision"] != basis["context_revision"],
            "revised_objectives": [identity for identity, revision in basis["objectives"].items()
                                   if prior_basis["objectives"].get(identity) != revision],
            "source_changes": _source_changes(previous.get("source_states", {}), source_states),
        }
        prior_conflicts = previous.get("evidence_conflicts", {}).get("items", {})
        current_conflicts = conflicts["items"]
        changes = [{"id": key, "previous": prior_conflicts.get(key), "current": current_conflicts.get(key)}
                   for key in sorted(prior_conflicts.keys() | current_conflicts.keys())
                   if prior_conflicts.get(key) != current_conflicts.get(key)]
        if changes:
            reflection["conflict_changes"] = changes
    return {"id": str(namespace), "revision": snapshot["revision"], "status": "current",
            "fingerprint": fingerprint, "source_states": source_states, "basis": basis,
            "tasks": tasks, "reflection": reflection, "evidence_conflicts": conflicts, "reasoning_context": reasoning}


def _review_projection(plan: dict, objectives: list[dict]) -> dict:
    states = {item["id"]: item for item in plan["tasks"]}
    assessments = {item["id"]: item.get("assessment", []) for item in objectives}
    completion: dict[str, str] = {}

    def outcome(task: dict) -> str:
        task_id = task["id"]
        if task_id in completion:
            return completion[task_id]
        if plan["status"] == "cancelled":
            status = "cancelled"
        elif plan["status"] == "superseded" or task["status"] in {"rejected", "revision_requested"}:
            status = "blocked"
        elif task["status"] == "awaiting_review":
            status = "unconfirmed"
        elif task["kind"] == "compare_evidence_conflict":
            status = "blocked"
        else:
            status = _aggregate([item["status"] for item in assessments.get(task["objective_id"], [])])
            if status != "contradicted" and any(outcome(states[dep]) != "verified" for dep in task["dependencies"]):
                status = "blocked"
        completion[task_id] = status
        return status

    return {key: value for key, value in plan.items() if key not in {"basis", "fingerprint", "tasks"}} | {
        "tasks": [{**task, "completion_status": outcome(task)} for task in plan["tasks"]],
    }


def _completion_blockers(snapshot: dict, objectives: list[dict], plan: dict | None) -> list[str]:
    blockers = []
    if snapshot.get("intake") and snapshot["intake"]["confirmed_revision"] is None:
        blockers.append("review_confirmation_required")
    if not snapshot["context"]:
        blockers.append("mission_context_missing")
    if not objectives or any(item["status"] != "verified" for item in objectives):
        blockers.append("objectives_unverified")
    if (not plan or plan["status"] != "current" or not plan["tasks"]
            or any(task["completion_status"] != "verified" for task in plan["tasks"])):
        blockers.append("review_plan_unverified")
    if (snapshot.get("analysis_request") or {}).get("status") in {"pending", "unknown"}:
        blockers.append("analysis_unresolved")
    if any(check["status"] == "queued" for check in snapshot.get("objective_checks", {}).values()):
        blockers.append("objective_check_pending")
    return blockers


def _review_status_guidance(snapshot: dict, plan: dict | None, objectives_unverified: bool,
                            *, objective_check_queued: bool) -> list[str]:
    if not plan or plan["status"] != "current":
        rebuild = snapshot.get("review_rebuild") or {}
        if plan and rebuild.get("status") == "queued" and rebuild.get("plan_id") == plan["id"]:
            return ["A replacement review plan is queued."]
        return ["Prepare a current review plan from the saved inputs."]

    tasks = plan["tasks"]
    guidance = []
    if any(not task["evidence_references"] for task in tasks):
        guidance.append("Link retained evidence to an objective before you check it.")
    if any(state in {"blocked", "contradicted"} for state in plan.get("source_states", {}).values()):
        guidance.append("Inspect the retained sources with unresolved integrity checks.")
    if plan.get("evidence_conflicts", {}).get("items"):
        guidance.append("Compare the conflicting retained observations in Review decisions.")
    if any(task["status"] in {"rejected", "revision_requested"} for task in tasks):
        guidance.append("Address the rejected steps or requested revisions in Review decisions.")
    if any(task["status"] == "awaiting_review" for task in tasks):
        guidance.append("The current review plan has decisions awaiting your review.")
    if objectives_unverified and not objective_check_queued and not guidance:
        guidance.append("Check the cited evidence against the unverified objective criteria.")
    return guidance


def _is_review_only(mission: PentestSession) -> bool:
    return ((mission.scope or {}).get("review_only") is True
            or getattr(mission, "context_type", None) == DEFENSIVE_ASSISTANCE)


def _conversation_goal(title: str, revision: int) -> dict:
    objective = Objective(id=mission_context.PRIMARY_OBJECTIVE, title=title, criteria=[Criterion(
        id="retained-evidence", statement="Substantiate the review conclusion with cited retained evidence.",
    )]).model_dump()
    objective["criteria"][0]["provenance"] = "session_default"
    return {
        **objective, "revision": revision, "status": "unconfirmed", "provenance": "operator_statement",
    }


def _remember_evidence(snapshot: dict, evidence: dict) -> dict:
    item = {"id": evidence["id"], "trust": evidence["trust"], "source": evidence["provenance"]}
    snapshot["recent_evidence"] = [item, *snapshot.get("recent_evidence", [])][:4]
    return item


def _adopted_sources(goal: dict) -> Iterator[dict]:
    return (item["analysis_source"] for item in (goal, *goal["criteria"]) if item.get("analysis_source"))


def _selected_quote(extraction: dict, field: str, index: int, source: str) -> str:
    quotes = extraction.get(field)
    if not isinstance(quotes, list) or index >= len(quotes):
        raise HTTPException(422, "Select a quote from the saved analysis")
    quote = quotes[index]
    if not isinstance(quote, str) or not quote.strip() or len(quote) > 320 or quote not in source:
        raise HTTPException(409, "The selected quote does not match the shared description")
    return quote.strip()


def _reopen_completion(snapshot: dict, cause: str) -> dict:
    prior = snapshot["completion"]
    snapshot.update(status=prior["prior_status"], generation=snapshot["generation"] + 1,
                    completion={**prior, "reopened_revision": snapshot["revision"], "reopen_cause": cause})
    if snapshot.get("review_plan"):
        snapshot["review_plan"] = {**snapshot["review_plan"], "status": "superseded"}
    return {"status": snapshot["status"], "completion_revision": prior["revision"], "cause": cause}


def _decided_reviews(reviews: list[dict], body: ReviewDecision) -> tuple[dict, list[dict]]:
    indexed = {item["id"]: item for item in reviews}
    previous = indexed.get(body.review_id)
    if not previous or previous["status"] != "awaiting_review":
        raise HTTPException(409, "Saved review is missing or already decided")
    if body.decision == "approved" and any(indexed[dep]["status"] != "approved" for dep in previous["dependencies"]):
        raise HTTPException(409, "Decide the prerequisite reviews before approving this task")
    decision = {"id": body.review_id, "status": body.decision, "reason": body.reason}
    return decision, [{**item, **decision} if item["id"] == body.review_id else item for item in reviews]


class InactiveReviewJob(Exception):
    """The pending row disappeared or no current delivery admits the job."""


class MissionCognition:
    async def _rows(self, db: AsyncSession, sid: str, owner: str, limit: int, *,
                    after: int | None = None, event_type: str | None = None) -> list[dict]:
        query, collection, sequence = _query(sid, owner, cognition=True)
        query = query.where(collection == COLLECTION)
        if event_type:
            query = query.where(DecisionLog.metadata_[("data", "type")].as_string() == event_type)
        if after is not None:
            query = query.where(sequence > after).order_by(sequence)
        else:
            query = query.order_by(sequence.desc())
        return list((await db.scalars(query.limit(limit))).all())

    async def configuration_locked(self, db: AsyncSession, sid: str, owner: str) -> dict | None:
        """Read the immutable selection inside the caller's owned-session transaction."""
        snapshot = await self.analysis_state_locked(db, sid, owner)
        return snapshot["configuration"] if snapshot else None

    async def analysis_state_locked(self, db: AsyncSession, sid: str, owner: str) -> dict | None:
        """Read the current analysis claim within the caller's owner-locked transaction."""
        rows = await self._rows(db, sid, owner, 1)
        return rows[0]["data"]["snapshot"] if rows else None

    async def view(self, sid: str, owner: str) -> dict:
        async with async_session() as db:
            mission = await owned_engagement(db, sid, owner, read_only=True)
            rows = await self._rows(db, sid, owner, 1)
            latest = rows[0] if rows else None
            snapshot = latest["data"]["snapshot"] if latest else _fresh(sid)
            # Fence the second read to the same snapshot under READ COMMITTED.
            if latest is None:
                discussion = []
            else:
                query, collection, sequence = _query(sid, owner, cognition=True)
                query = query.where(
                    collection == COLLECTION, sequence <= latest["sequence"],
                    DecisionLog.metadata_[("data", "type")].as_string().in_(
                        ("mission_created", "discussion_added", "conversation_message"),
                    ),
                    DecisionLog.metadata_[("data", "change", "text")].as_string().is_not(None),
                ).order_by(sequence.desc()).limit(DISCUSSION_LIMIT)
                discussion = list((await db.scalars(query)).all())
            objectives = await self._current_objectives(db, sid, owner, snapshot["objectives"])
            review_plan = await self._current_review_plan(db, sid, owner, snapshot, objectives)
            intake = snapshot.get("intake")
            if intake:
                reference = intake.get("reference")
                intake = {**intake, "reference_current": await mission_context.reference_current(db, owner, reference)
                          if reference else None,
                          "worker_state": "unchecked" if settings.KALI_AGENT_URL else "not_configured"}
        analysis_request = snapshot.get("analysis_request")
        if analysis_request:
            analysis_request = {key: value for key, value in analysis_request.items() if key != "excerpt_sha256"}
            if analysis_request["status"] == "failed" and analysis_request.get("code"):
                analysis_request["message"] = public_error(analysis_request["code"])
        analyses = _role_analyses(snapshot)
        blockers = _completion_blockers(snapshot, objectives, review_plan)
        if snapshot["status"] == "completed":
            completion_state = "review_required" if blockers else "verified"
        elif (snapshot.get("completion") or {}).get("reopened_revision"):
            completion_state = "reopened"
        else:
            completion_state = "unconfirmed"
        return {
            **snapshot, "review_only": _is_review_only(mission),
            **({"intake": intake} if intake else {}),
            "event_cursor": latest["sequence"] if latest else 0,
            "objectives": objectives, "review_plan": review_plan,
            "documents": snapshot.get("documents", []),
            "completion_state": completion_state, "completion_blockers": blockers,
            "analyses": analyses,
            "passage_analyses": {role: {key: value for key, value in analysis.items() if key != "spans"}
                                 for role, analysis in snapshot.get("passage_analyses", {}).items()},
            "last_analysis": max(analyses.values(), key=lambda item: item["revision"], default=None),
            "analysis_request": analysis_request,
            "discussion": [
                {"id": row["id"], "timestamp": row["timestamp"], "text": row["data"]["change"]["text"],
                 **{key: row["data"]["change"][key] for key in ("reply", "reply_text") if key in row["data"]["change"]}}
                for row in reversed(discussion)
            ],
        }

    @staticmethod
    async def _current_objectives(db: AsyncSession, sid: str, owner: str, objectives: list[dict]) -> list[dict]:
        references = _integrity_refs([item for item in objectives if "assessment" in item])
        if not references:
            return _project_objectives(objectives)
        evidence = await _referenced_evidence(db, sid, owner, references)
        states = await _har_integrity_states(db, sid, references, evidence)
        return _project_objectives(objectives, states)

    @staticmethod
    async def _current_review_plan(db: AsyncSession, sid: str, owner: str, snapshot: dict,
                                   objectives: list[dict]) -> dict | None:
        plan = snapshot.get("review_plan")
        if plan is None:
            return None
        if plan["status"] == "current":
            references = {ref for task in plan["tasks"] for ref in task["evidence_references"]}
            evidence = await _referenced_evidence(db, sid, owner, references)
            fingerprint, _, _, _ = await _current_plan_basis(
                db, sid, owner, snapshot, references, evidence, include_reasoning="reasoning_context" in plan,
            )
            if fingerprint != plan["fingerprint"]:
                plan = {**plan, "status": "superseded"}
        return _review_projection(plan, objectives)

    async def events(self, sid: str, owner: str, after: int = 0, limit: int = 50) -> dict:
        limit = max(1, min(limit, GRAPH_LIMIT))
        async with async_session() as db:
            await owned_engagement(db, sid, owner, read_only=True)
            rows = await self._rows(db, sid, owner, limit + 1, after=max(0, after))
        items = [_event(row, sid) for row in rows[:limit]]
        return {"events": items, "cursor": items[-1]["sequence"] if items else max(0, after),
                "has_more": len(rows) > limit}

    async def graph(self, sid: str, owner: str, kind: GraphKind, limit: int = 50) -> dict:
        limit = max(1, min(limit, GRAPH_LIMIT))
        async with async_session() as db:
            mission = await owned_engagement(db, sid, owner, read_only=True)
            if kind == "asset":
                records = await _latest_records(db, sid, owner, "research_models", 1)
                snapshot = await self.analysis_state_locked(db, sid, owner) or {}
                intake = snapshot.get("intake") or {}
                reference = intake.get("reference")
                association = None
                if reference:
                    current = await mission_context.reference_current(db, owner, reference)
                    association = _node(_id("scope_reference", digest([reference["session_id"], reference["asset"]])),
                                        "asset_reference", reference["label"], reference["source"],
                                        "recorded" if current else "scope_changed", intake["revision"],
                                        source_reference=reference["session_id"])
                return self._asset_graph(sid, mission.scope or {}, records[0] if records else {}, limit, association)
            if kind == "evidence":
                items = await _latest_records(db, sid, owner, "evidence", limit + 1)
                conflicts = await _latest_records(db, sid, owner, "evidence_conflicts", limit + 1)
                findings = await _latest_records(db, sid, owner, "verification_findings", limit + 1)
                evidence = {item["id"]: item for item in items[:limit]}
                source_states = await _plan_source_states(db, sid, set(evidence), evidence)
                snapshot = await self.analysis_state_locked(db, sid, owner) or {}
                return self._evidence_graph(items, conflicts, findings, limit, source_states=source_states,
                                            documents=snapshot.get("documents", []))
            snapshot = await self.analysis_state_locked(db, sid, owner) or _fresh(sid)
            snapshot = {**snapshot, "objectives": await self._current_objectives(
                db, sid, owner, snapshot["objectives"],
            )}
            snapshot["review_plan"] = await self._current_review_plan(db, sid, owner, snapshot, snapshot["objectives"])
            reviews = await _latest_records(db, sid, owner, "tasks", limit + 1, internal_reviews=True)
            hypotheses = await _latest_records(db, sid, owner, "research_hypotheses", limit + 1)
            return self._reasoning_graph(snapshot, reviews, hypotheses, limit)

    @staticmethod
    def _asset_graph(sid: str, scope: dict, model: dict, limit: int, association: dict | None = None) -> dict:
        nodes = [association] if association else []
        edges = []
        for item in sorted(set(value for value in scope.get("targets", []) if isinstance(value, str))):
            identity = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-scope-asset:{sid}:{item}"))
            nodes.append(_node(_id("scope", identity), "asset", item, "session_scope", "declared", None))
        state = "current_scope" if model.get("scope_digest") == digest(scope) else "scope_changed"
        for item in model.get("nodes", ()):
            nodes.append(_node(_id("asset", item["id"]), item["kind"], item["label"],
                               "retained_application_model", state, model["revision"], item["evidence_references"]))
        for item in model.get("edges", ()):
            edges.append({**_edge(_id("asset", item["source"]), _id("asset", item["target"]), item["relation"]),
                          "evidence_references": item.get("evidence_references", [])})
        return _graph("asset", nodes, edges, limit)

    @staticmethod
    def _reasoning_graph(snapshot: dict, reviews: list[dict], hypotheses: list[dict], limit: int) -> dict:
        nodes = []
        edges = []
        adopted = {}

        def cite_analysis(node_id: str, source: dict | None) -> None:
            if source:
                source_id = _id("adopted_analysis", source["request_id"])
                adopted[source_id] = source
                edges.append(_edge(node_id, source_id, "quoted_from"))

        for goal in snapshot["objectives"]:
            identity = _id("objective", goal["id"])
            refs = list(dict.fromkeys(ref for criterion in goal["criteria"] for ref in criterion["evidence_references"]))
            nodes.append(_node(identity, "objective", goal["title"], goal["provenance"], goal["status"],
                               goal["revision"], refs))
            cite_analysis(identity, goal.get("analysis_source"))
            edges.extend(_edge(identity, _id("objective", ref), "requires") for ref in goal["dependencies"])
        for goal in snapshot["objectives"]:
            assessments = {item["id"]: item["status"] for item in goal.get("assessment", [])}
            for criterion in goal["criteria"]:
                identity = _id("criterion", digest([goal["id"], criterion["id"]]))
                nodes.append(_node(identity, "criterion", criterion["statement"], criterion.get("provenance", "operator_statement"),
                                   assessments.get(criterion["id"], "unconfirmed"), goal["revision"],
                                   criterion["evidence_references"]))
                edges.append(_edge(identity, _id("objective", goal["id"]), "tests"))
                cite_analysis(identity, criterion.get("analysis_source"))
        for identity, source in adopted.items():
            nodes.append(_node(identity, "adopted_analysis", f"{source['role'].title()} analysis source", "model_excerpt",
                               "recorded", source["analysis_revision"], model_id=source["model_id"],
                               role=source["role"], request_id=source["request_id"]))
        plan = snapshot.get("review_plan") or {}
        for task in plan.get("tasks", ()):
            identity = _id("local_review", task["id"])
            state = task["status"] if plan["status"] == "current" else plan["status"]
            nodes.append(_node(identity, "review_proposal", task["purpose"], "local_plan", state,
                               plan["revision"], task["evidence_references"], completion_status=task["completion_status"]))
            edges.append(_edge(identity, _id("objective", task["objective_id"]), "reviews"))
            edges.extend(_edge(identity, _id("local_review", dep), "requires") for dep in task["dependencies"])
            edges.extend(_edge(identity, ref, "considers") for ref in task.get("reasoning_references", ()))
        for role, analysis in sorted(_role_analyses(snapshot).items()):
            source = _id("role_analysis", role)
            nodes.append(_node(source, "role_analysis", analysis["summary"], "model_hypothesis", "unconfirmed",
                               analysis["revision"], model_id=analysis["model_id"], role=role))
            for review in analysis.get("proposed_reviews", ()):
                identity = _id("proposal", review["id"])
                nodes.append(_node(identity, "review_proposal", review["purpose"], "model_proposal", review["status"],
                                   analysis["revision"], review["evidence_references"]))
                edges.append(_edge(identity, source, "derived_from"))
                edges.extend(_edge(identity, _id("proposal", ref), "requires") for ref in review["dependencies"])
        for item in reviews:
            identity = _id("task", item["id"])
            nodes.append(_node(identity, "saved_review", item["objective"], "team_ledger", item["state"],
                               item["revision"], item["evidence_inputs"]))
            edges.extend(_edge(identity, _id("task", ref), "requires") for ref in item["dependencies"])
        for item in hypotheses:
            state = str(item["state"]).lower()
            # Report historical confirmation without asserting current verification.
            nodes.append(_node(_id("hypothesis", item["id"]), "hypothesis", item["title"], "research_ledger",
                               "past_confirmation" if state == "confirmed" else state,
                               item["revision"], item["supporting_evidence"]))
        context = snapshot.get("context")
        if context:
            source = _id("context", snapshot["session_id"])
            nodes.append(_node(source, "mission_context", context["description"], "operator_statement", "recorded",
                               context["revision"], context.get("evidence_references")))
            cited = set(context.get("document_references", ()))
            for document in snapshot.get("documents", ()):
                if document["id"] in cited:
                    identity = _id("document", document["id"])
                    nodes.append(_node(identity, "document", document["name"], "operator_document", "unconfirmed",
                                       None, source_reference=document["id"]))
                    edges.append(_edge(source, identity, "cites_document"))
            for passage in context.get("document_passages", ()):
                identity = _id("document_passage", digest(passage))
                label = f"Redacted line {passage['line']}, column {passage['column']}"
                nodes.append(_node(identity, "document_passage", label, "operator_document", "unconfirmed",
                                   context["revision"], passage=passage))
                edges.append(_edge(source, identity, "cites_passage"))
                edges.append(_edge(identity, _id("document", passage["document_id"]), "quoted_from"))
            for role, analysis in sorted(snapshot.get("passage_analyses", {}).items()):
                identity = _id("passage_analysis", analysis["request_id"])
                nodes.append(_node(identity, "passage_analysis", f"{role.title()} passage analysis", "model_excerpt",
                                   "unconfirmed", analysis["revision"], model_id=analysis["model_id"], role=role,
                                   request_id=analysis["request_id"]))
                edges.append(_edge(identity, _id("document_passage", digest(analysis["passage"])), "derived_from"))
            for field, kind, state in (("known_facts", "stated_fact", "unconfirmed"),
                                       ("unknowns", "question", "unresolved"),
                                       ("restrictions", "restriction", "recorded")):
                for label in dict.fromkeys(context.get(field, ())):
                    identity = _id("context_item", digest([snapshot["session_id"], field, label]))
                    nodes.append(_node(identity, kind, label, "operator_statement", state, context["revision"]))
                    edges.append(_edge(identity, source, "stated_in"))
        for role, analysis in sorted(_role_analyses(snapshot).items()):
            source = _id("role_analysis", role)
            seen = set()
            for item in analysis.get("hypotheses", ()):
                identity = _id("model_hypothesis", digest([role, item["text"], sorted(item["evidence_references"])]))
                if identity not in seen:
                    seen.add(identity)
                    nodes.append(_node(identity, "hypothesis", item["text"], "model_hypothesis", "unconfirmed",
                                       analysis["revision"], item["evidence_references"]))
                    edges.append(_edge(identity, source, "proposed_in"))
            extracted = analysis.get("extraction") or {}
            for field, kind, state in (("stated_facts", "quoted_statement", "unconfirmed"),
                                       ("uncertainties", "question", "unresolved")):
                for label in dict.fromkeys(extracted.get(field, ())):
                    identity = _id("analysis_excerpt", digest([role, field, label]))
                    nodes.append(_node(identity, kind, label, "model_excerpt", state, analysis["revision"]))
                    edges.append(_edge(identity, source, "quoted_in"))
        return _graph("reasoning", nodes, edges, limit)

    @staticmethod
    def _evidence_graph(items: list[dict], conflicts: list[dict], findings: list[dict], limit: int, *,
                        source_states: dict | None = None, documents: Sequence[dict] = ()) -> dict:
        nodes = []
        edges = []
        for item in conflicts:
            identity = _id("conflict", item["id"])
            refs = item["evidence_references"]
            nodes.append(_node(identity, "conflict", item["reason"], "evidence_ledger", item["disposition"],
                               item["revision"], refs))
            edges.extend(_edge(identity, ref, "challenges") for ref in refs)
        for item in items:
            nodes.append(_node(item["id"], "observation", item["summary"], item["provenance"], item["trust"],
                               None, source_reference=item["source_id"], observed_at=item["source_timestamp"],
                               hashes=item["hashes"], source_integrity=(source_states or {}).get(item["id"])))
        for item in findings:
            identity = _id("finding", item["id"])
            refs = item.get("evidence_references", [])
            nodes.append(_node(identity, "finding_review", item["title"], "verification_ledger",
                               "recorded_" + item["state"], item["revision"], refs))
            edges.extend(_edge(identity, ref, "cites") for ref in refs)
        for document in documents:
            nodes.append(_node(_id("document", document["id"]), "document", document["name"],
                               "operator_document", "unconfirmed", None, source_reference=document["id"],
                               hashes={"content_sha256": document["sha256"]}))
        return _graph("evidence", nodes, edges, limit)

    @staticmethod
    def _append_event(db: AsyncSession, sid: str, owner: str, event_id: str, sequence: int,
                      fingerprint: str, payload: dict) -> dict:
        event = {"id": event_id, "sequence": sequence, "collection": COLLECTION, "entity_id": ENTITY,
                 "data": public(payload), "fingerprint": fingerprint,
                 "timestamp": datetime.now(timezone.utc).isoformat(), "actor": owner}
        db.add(DecisionLog(id=event_id, session_id=sid, user_id=owner, decision_type=COGNITION_EVENT, metadata_=event))
        return event

    async def record_creation(self, db: AsyncSession, sid: str, owner: str, request_id: uuid.UUID,
                              opening_message: str | None = None) -> None:
        """Record the initial review-only state in the session creation transaction."""
        snapshot = {**_fresh(sid), "revision": 1}
        change = {"status": snapshot["status"], "review_only": True}
        if opening_message is not None:
            intake = await mission_context.prepare(db, owner, opening_message, snapshot["revision"])
            context = Context(description=opening_message[:4000], language="en").model_dump(mode="json")
            context.update(provenance="operator_statement", revision=1)
            title = " ".join(opening_message.split())
            if len(title) > 500:
                title = title[:499].rstrip() + "…"
            goal = _conversation_goal(title, 1)
            snapshot.update(context=context, objectives=[goal], intake=intake)
            if intake["state"] in {"ready", "evidence_only"}:
                snapshot["review_plan"] = await _make_review_plan(db, sid, owner, snapshot)
            change.update(text=opening_message[:4000], intake=intake, objective=goal,
                          plan_id=(snapshot.get("review_plan") or {}).get("id"))
        payload = {"revision": 1, "type": "mission_created", "origin": "operator",
                   "correlation_id": str(request_id), "snapshot": snapshot, "change": change}
        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-mission-created:{sid}"))
        self._append_event(db, sid, owner, event_id, 1, digest(change), payload)

    @staticmethod
    async def _queue_review_rebuild(db: AsyncSession, sid: str, owner: str, snapshot: dict,
                                    correlation_id: str, *, cause: str) -> dict:
        if (not settings.MISSION_REVIEW_QUEUE_ENABLED or snapshot["status"] not in {"draft", "active"}
                or not _is_review_only(await owned_engagement(db, sid, owner, read_only=True))):
            return {}
        plan_id = snapshot["review_plan"]["id"]
        job_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-review-rebuild:{sid}:{plan_id}"))
        rebuild = {"id": job_id, "plan_id": plan_id, "status": "queued", "cause": cause}
        snapshot["review_rebuild"] = rebuild
        db.add(MissionReviewJob(id=job_id, session_id=sid, owner_id=owner, request_id=correlation_id,
                                kind="plan_rebuild", generation=snapshot["generation"]))
        return {"rebuild": rebuild}

    async def note_evidence_conflict_locked(self, db: AsyncSession, sid: str, owner: str, conflict: dict) -> None:
        """Invalidate a cited plan in the owner's existing evidence transaction."""
        rows = await self._rows(db, sid, owner, 1)
        if not rows:
            return
        latest = rows[0]
        prior = latest["data"]["snapshot"]
        plan = prior.get("review_plan") or {}
        if plan.get("status") != "current":
            return
        cited = {ref for task in plan["tasks"] for ref in task["evidence_references"]}
        if not cited.intersection(conflict["evidence_references"]):
            return
        active = conflict["disposition"] in OPEN_EVIDENCE_CONFLICTS
        if not active and conflict["id"] not in plan.get("evidence_conflicts", {}).get("items", {}):
            return
        snapshot = {**prior, "revision": prior["revision"] + 1,
                    "review_plan": {**plan, "status": "superseded"}}
        change = {"plan_id": plan["id"], "conflict_id": conflict["id"], "disposition": conflict["disposition"],
                  "conflict_revision": conflict["revision"]}
        kind = "review_inputs_changed"
        if snapshot["status"] == "completed":
            change.update(_reopen_completion(snapshot, "evidence_conflict"))
            kind = "mission_reopened"
        change.update(await self._queue_review_rebuild(db, sid, owner, snapshot, conflict["id"], cause="evidence_conflict"))
        payload = {"revision": snapshot["revision"], "type": kind, "origin": "evidence_ledger",
                   "correlation_id": conflict["id"], "snapshot": snapshot, "change": change}
        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-review-conflict:{sid}:{conflict['id']}:{conflict['revision']}"))
        self._append_event(db, sid, owner, event_id, latest["sequence"] + 1, digest(change), payload)

    async def note_catalogued_evidence_locked(self, db: AsyncSession, sid: str, owner: str, source: dict) -> None:
        """Publish new retained evidence in the same transaction as its catalog entry."""
        rows = await self._rows(db, sid, owner, 1)
        if not rows or not rows[0]["data"]["snapshot"].get("intake"):
            return
        latest, = rows
        prior = latest["data"]["snapshot"]
        snapshot = {**prior, "revision": prior["revision"] + 1}
        change = {"evidence": _remember_evidence(snapshot, source["data"])}
        payload = {"revision": snapshot["revision"], "type": "evidence_catalogued", "origin": "evidence_ledger",
                   "correlation_id": source["id"], "snapshot": snapshot, "change": change}
        event_id = _request_event_id(sid, f"catalog:{source['id']}")
        self._append_event(db, sid, owner, event_id, latest["sequence"] + 1, digest(change), payload)

    async def note_research_changed_locked(self, db: AsyncSession, mission: PentestSession, source_event: dict,
                                           revisions: list[dict]) -> None:
        """Check selected reasoning against newly saved ledger rows under the mission lock."""
        if not _is_review_only(mission):
            return
        sid, owner = mission.id, mission.user_id
        rows = await self._rows(db, sid, owner, 1)
        if not rows:
            return
        latest = rows[0]
        prior = latest["data"]["snapshot"]
        plan = prior.get("review_plan") or {}
        previous = plan.get("reasoning_context")
        if plan.get("status") != "current" or previous is None:
            return
        references = {ref for task in plan["tasks"] for ref in task["evidence_references"]}
        if not references or not any(
            event["collection"] == "research_models"
            or _id("hypothesis", event["entity_id"]) in previous["items"]
            or references.intersection(event["data"].get("supporting_evidence", ()))
            for event in revisions
        ):
            return
        evidence = await _referenced_evidence(db, sid, owner, references)
        states = await _plan_source_states(db, sid, references, evidence)
        current = await _planning_hypotheses(db, sid, owner, references, evidence, states)
        if current == previous:
            return
        snapshot = {**prior, "revision": prior["revision"] + 1,
                    "review_plan": {**plan, "status": "superseded"}}
        old, new = previous["items"], current["items"]
        changes = [{"id": key, "previous_revision": old.get(key, {}).get("revision"),
                    "current_revision": new.get(key, {}).get("revision")}
                   for key in sorted(old.keys() | new.keys()) if old.get(key) != new.get(key)]
        correlation_id = source_event["id"]
        change = {"plan_id": plan["id"], "research_changes": changes, "truncated": current["truncated"],
                  "source_collection": source_event["collection"], "source_record": source_event["entity_id"]}
        change.update(await self._queue_review_rebuild(db, sid, owner, snapshot, correlation_id, cause="planning_hypotheses"))
        payload = {"revision": snapshot["revision"], "type": "review_reasoning_changed", "origin": "research_ledger",
                   "correlation_id": correlation_id, "snapshot": snapshot, "change": change}
        event_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-review-research:{sid}:{correlation_id}"))
        self._append_event(db, sid, owner, event_id, latest["sequence"] + 1, digest(change), payload)

    async def _write(self, sid: str, owner: str, request_key: str, correlation_id: str,
                     kind: str, expected_revision: int | None, operation: dict,
                     build: Callable[[AsyncSession, dict], Awaitable[dict]],
                     *, origin: str = "operator") -> dict:
        # The owner lock serializes writes with evidence catalog changes as well as cognition writes.
        event_id = _request_event_id(sid, request_key)
        fingerprint = digest({"type": kind, "revision": expected_revision, **operation})
        async with async_session() as db:
            session = await owned_engagement(db, sid, owner)
            if kind in {"mission_completed", "mission_reopened", "objective_check_requested",
                        "objective_check_settled", "review_plan_rebuild_settled", "conversation_message",
                        "conversation_review_started", "analysis_objective_adopted",
                        "archive_integrity_requested"} and not _is_review_only(session):
                raise HTTPException(409, "This operation applies to review-only missions")
            query, collection, _ = _query(sid, owner, cognition=True)
            receipt = await db.scalar(query.where(DecisionLog.id == event_id, collection == COLLECTION))
            if receipt is not None:
                if receipt["fingerprint"] != fingerprint:
                    raise HTTPException(409, "Request ID already bound to a different operation")
                return {**_event(receipt, sid), "duplicate": True}

            rows = await self._rows(db, sid, owner, 1)
            latest = rows[0] if rows else None
            prior = latest["data"]["snapshot"] if latest else _fresh(sid)
            if expected_revision is not None and prior["revision"] != expected_revision:
                raise HTTPException(409, "Mission changed. Refresh before applying this change.")
            snapshot = {**prior, "revision": prior["revision"] + 1, "analyses": _role_analyses(prior)}
            snapshot.pop("last_analysis", None)
            change = await build(db, snapshot)
            context = {key: value for key, value in snapshot.items() if key != "analyses"}
            # Roles have a fixed cardinality. One contribution can no longer consume another role's storage allowance.
            if (len(json.dumps(context, ensure_ascii=False).encode()) > MAX_CONTEXT_BYTES
                    or any(len(json.dumps(analysis, ensure_ascii=False).encode()) > MAX_CONTEXT_BYTES
                           for analysis in snapshot["analyses"].values())):
                raise HTTPException(422, "Mission context exceeds its storage limit")
            if kind == "configure" or (kind == "conversation_review_started" and snapshot["configuration"]):
                # Fail closed for older inference routes once a catalog model has been pinned.
                session.metadata_ = {**(getattr(session, "metadata_", None) or {}), "cognition_configured": True}
            payload = {"revision": snapshot["revision"], "type": kind, "origin": origin,
                       "correlation_id": correlation_id, "snapshot": snapshot, "change": change}
            sequence = latest["sequence"] + 1 if latest else 1
            event = self._append_event(db, sid, owner, event_id, sequence, fingerprint, payload)
            await db.commit()
        return {**_event(event, sid), "duplicate": False}

    async def attach_document(self, sid: str, owner: str, body: DocumentInput) -> dict:
        details = document_details(sid, body)

        async def attach(db: AsyncSession, snapshot: dict) -> dict:
            if snapshot["status"] not in {"draft", "active"}:
                raise HTTPException(409, "This mission cannot accept documents in its current state")
            documents = snapshot.get("documents", [])
            if len(documents) >= MAX_DOCUMENTS:
                raise HTTPException(409, "This mission has reached its document limit")
            retain_document(db, sid, owner, details, body.text)
            snapshot["documents"] = [*documents, details]
            return {"document": details}

        request_id = str(body.request_id)
        operation = {"sha256": details["sha256"], "name": body.name, "language": body.language}
        return await self._write(sid, owner, request_id, request_id, "document_attached",
                                 body.expected_revision, operation, attach)

    async def preview_document(self, sid: str, owner: str, document_id: uuid.UUID, *,
                               query: str | None = None, reference: PassageReference | None = None) -> dict:
        async with async_session() as db:
            await owned_engagement(db, sid, owner, read_only=True)
            snapshot = await self.analysis_state_locked(db, sid, owner) or {}
            details = next((item for item in snapshot.get("documents", ()) if item["id"] == str(document_id)), None)
            if details is None:
                raise HTTPException(404, "Document not found in this mission")
            if query is not None:
                text = await redacted_document(db, sid, owner, details)
                return search_passages(text, str(document_id), query)
            if reference is not None:
                if reference.document_id != document_id:
                    raise HTTPException(422, "The passage must identify the requested document")
                text = await redacted_document(db, sid, owner, details)
                return {"document": details, "passage": resolve_passage(text, reference.model_dump(mode="json"))}
            return await document_preview(db, sid, owner, details)

    async def _check_objective(self, db: AsyncSession, sid: str, owner: str,
                               snapshot: dict, objective_id: str, correlation_id: str) -> dict:
        goals = snapshot["objectives"]
        target = next((goal for goal in goals if objective_id == goal["id"]), None)
        if target is None:
            raise HTTPException(404, "Mission objective not found")
        refs = _integrity_refs([goal for goal in goals if "assessment" in goal or goal is target])
        plan = snapshot.get("review_plan") or {}
        plan_refs = ({ref for task in plan["tasks"] for ref in task["evidence_references"]}
                     if plan.get("status") == "current" else set())
        evidence = await _referenced_evidence(db, sid, owner, refs | plan_refs)
        plan_integrity = _plan_integrity_refs(plan_refs, evidence)
        integrity = await _har_integrity_states(db, sid, refs | plan_integrity, evidence)
        updated = {**target, "assessment_revision": snapshot["revision"],
                   "assessment": _assessment(target, integrity)}
        snapshot["objectives"] = _project_objectives(
            [updated if goal is target else goal for goal in goals], integrity,
        )
        change = {"objective": next(goal for goal in snapshot["objectives"] if goal["id"] == objective_id)}
        if plan.get("status") == "current":
            states = {ref: integrity[ref] for ref in plan_integrity}
            fingerprint, _, _, reasoning = await _current_plan_basis(
                db, sid, owner, snapshot, plan_refs, evidence, include_reasoning="reasoning_context" in plan,
                states=states,
            )
            if fingerprint != plan["fingerprint"]:
                snapshot["review_plan"] = {**plan, "status": "superseded"}
                changes = _source_changes(plan.get("source_states", {}), states)
                reasoning_changed = reasoning != plan.get("reasoning_context")
                cause = "evidence_integrity" if changes else "planning_hypotheses" if reasoning_changed else "review_basis_changed"
                change["invalidated_plan"] = {"id": plan["id"], "cause": cause, "source_changes": changes}
                if changes or reasoning_changed:
                    change.update(await self._queue_review_rebuild(db, sid, owner, snapshot, correlation_id, cause=cause))
        return change

    async def _request_objective_check(self, db: AsyncSession, sid: str, owner: str, snapshot: dict,
                                       objective_id: str, request_id: str, *, queue: bool) -> dict:
        checks = snapshot.get("objective_checks", {})
        if checks.get(objective_id, {}).get("status") == "queued":
            raise HTTPException(409, "An evidence check is already queued for this objective")
        if not queue:
            return await self._check_objective(db, sid, owner, snapshot, objective_id, request_id)
        if not any(goal["id"] == objective_id for goal in snapshot["objectives"]):
            raise HTTPException(404, "Mission objective not found")
        job_id = str(uuid.uuid5(uuid.NAMESPACE_URL, f"aria-objective-check:{sid}:{request_id}"))
        check = {"id": job_id, "objective_id": objective_id, "status": "queued"}
        snapshot["objective_checks"] = {**checks, objective_id: check}
        db.add(MissionReviewJob(id=job_id, session_id=sid, owner_id=owner, request_id=request_id,
                                objective_id=objective_id, generation=snapshot["generation"]))
        return {"check": check}

    async def settle_review_job(self, job_id: str, *, delivery_exhausted: bool = False) -> bool:
        async with async_session() as db:
            identity = (await db.execute(select(
                MissionReviewJob.session_id, MissionReviewJob.owner_id, MissionReviewJob.request_id, MissionReviewJob.kind,
            ).where(MissionReviewJob.id == job_id))).one_or_none()
        if identity is None:
            return False
        sid, owner, request_id, kind = identity
        rebuild = kind == "plan_rebuild"

        async def settle(db: AsyncSession, snapshot: dict) -> dict:
            # Lock mission before outbox row, matching the enqueue and cancellation paths.
            job = await db.scalar(select(MissionReviewJob).where(MissionReviewJob.id == job_id).with_for_update())
            if not job or job.kind != kind or not job.delivery_attempts:
                raise InactiveReviewJob
            current = (snapshot.get("review_rebuild") if rebuild
                       else snapshot.get("objective_checks", {}).get(job.objective_id))
            if not current or current["id"] != job_id or current["status"] != "queued":
                raise InactiveReviewJob
            check = {**current, "delivery_attempts": job.delivery_attempts}
            result: dict = {}
            plan = snapshot.get("review_plan") or {}
            if snapshot["status"] not in {"active", "draft"}:
                check.update(status="cancelled", code="mission_inactive")
            elif job.generation != snapshot["generation"]:
                check.update(status="superseded", code="mission_inputs_changed")
            elif rebuild and (plan.get("status"), plan.get("id")) != ("superseded", current["plan_id"]):
                check.update(status="superseded", code="plan_changed")
            elif delivery_exhausted:
                check.update(status="failed", code="delivery_exhausted")
            elif rebuild:
                revised = await _make_review_plan(db, sid, owner, snapshot)
                snapshot["review_plan"] = revised
                check.update(status="completed", new_plan_id=revised["id"])
                result = {"review_plan": _review_projection(revised, snapshot["objectives"])}
            else:
                result = await self._check_objective(db, sid, owner, snapshot, job.objective_id, job.request_id)
                check["status"] = "completed"
            if rebuild:
                snapshot["review_rebuild"] = check
            else:
                snapshot["objective_checks"] = {**snapshot["objective_checks"], job.objective_id: check}
            await db.delete(job)
            return {"rebuild" if rebuild else "check": check, **result}

        try:
            event_type = "review_plan_rebuild_settled" if rebuild else "objective_check_settled"
            event = await self._write(sid, owner, f"review-job:{job_id}", request_id, event_type,
                                      None, {"job_id": job_id}, settle, origin="local_review_queue")
        except InactiveReviewJob:
            return False
        except HTTPException as error:
            if error.status_code == 404:
                return False
            raise
        return not event["duplicate"]

    @staticmethod
    async def _stop_review_jobs(db: AsyncSession, sid: str, owner: str, snapshot: dict, *,
                                status: str, code: str, include_checks: bool = True) -> dict:
        checks = snapshot.get("objective_checks", {})
        changed = {objective: {**check, "status": status, "code": code}
                   for objective, check in checks.items() if include_checks and check["status"] == "queued"}
        ids = [check["id"] for check in changed.values()]
        stopped: dict = {}
        if changed:
            snapshot["objective_checks"] = {**checks, **changed}
            stopped["stopped_checks"] = list(changed.values())
        rebuild = snapshot.get("review_rebuild") or {}
        if rebuild.get("status") == "queued":
            snapshot["review_rebuild"] = stopped["stopped_rebuild"] = {**rebuild, "status": status, "code": code}
            ids.append(rebuild["id"])
        if ids:
            await db.execute(delete(MissionReviewJob).where(MissionReviewJob.session_id == sid,
                             MissionReviewJob.owner_id == owner, MissionReviewJob.id.in_(ids)))
        return stopped

    async def mutate(self, sid: str, owner: str, body: Mutation) -> dict:
        async def apply(db: AsyncSession, snapshot: dict) -> dict:
            kind = body.type
            status = snapshot["status"]
            intake = snapshot.get("intake")
            awaiting_confirmation = intake and intake["confirmed_revision"] is None
            if kind in {"mission_completed", "mission_reopened"}:
                completing = kind == "mission_completed"
                if status not in ({"draft", "active"} if completing else {"completed"}):
                    raise HTTPException(409, "Invalid mission transition")
                objectives = await self._current_objectives(db, sid, owner, snapshot["objectives"])
                plan = await self._current_review_plan(db, sid, owner, snapshot, objectives)
                blockers = _completion_blockers(snapshot, objectives, plan)
                if completing:
                    if blockers:
                        raise HTTPException(409, "Verify the objectives and resolve the review plan and pending analysis before completing")
                    proof = {"revision": snapshot["revision"], "prior_status": status, "plan_id": plan["id"],
                             "objective_revisions": {item["id"]: item["revision"] for item in objectives},
                             "evidence_references": sorted(_integrity_refs(objectives))}
                    snapshot.update(status="completed", generation=snapshot["generation"] + 1,
                                    completion=proof, objectives=objectives)
                    return {"status": "completed", "completion": proof}
                if not blockers:
                    raise HTTPException(409, "The saved completion still verifies against current evidence")
                snapshot["objectives"] = objectives
                return _reopen_completion(snapshot, "verification_changed")
            if status == "completed":
                raise HTTPException(409, "Completed mission is read-only until verification changes")
            if isinstance(body, ReconcileAnalysis):
                previous = snapshot.get("analysis_request") or {}
                if previous.get("id") != str(body.analysis_request_id) or previous.get("status") not in {"pending", "unknown"}:
                    raise HTTPException(409, "Model request no longer needs reconciliation")
                from llm.engagement_budget import reconciled_analysis_attempt

                attempt = await reconciled_analysis_attempt(db, sid, owner, previous["id"], previous["model_id"])
                if attempt is None:
                    resolution = {"status": "failed", "code": "provider_admission_absent"}
                elif attempt["state"] == "succeeded":
                    resolution = {"status": "superseded", "code": "response_not_retained", "attempt_id": attempt["attempt_id"]}
                else:
                    resolution = {"status": "failed", "code": "provider_failure_reconciled", "attempt_id": attempt["attempt_id"]}
                snapshot["analysis_request"] = {**previous, **resolution}
                return {"request": {"id": previous["id"], **resolution}}

            if status == "cancelled":
                raise HTTPException(409, "Cancelled mission is read-only")
            if status == "paused" and kind not in {"mission_resumed", "mission_cancelled"}:
                raise HTTPException(409, "Resume the mission before editing saved records")

            if isinstance(body, ConversationMessage):
                return await self._conversation_message(db, sid, owner, snapshot, public(body.text))

            if isinstance(body, AdoptAnalysisObjective):
                return await self._adopt_analysis_objective(db, sid, owner, snapshot, body)

            if isinstance(body, CheckArchiveIntegrity):
                return await self._check_archive_integrity(db, sid, owner, snapshot, body)

            if isinstance(body, StartConversationReview):
                if status != "draft" or not awaiting_confirmation:
                    raise HTTPException(409, "The mission is no longer awaiting confirmation")
                if intake["state"] not in {"ready", "evidence_only"}:
                    raise HTTPException(409, "Choose a saved asset or continue with an evidence-only review")
                reference = intake.get("reference")
                if reference and not await mission_context.reference_current(db, owner, reference):
                    raise HTTPException(409, "The saved scope changed. Refresh and confirm the current reference.")
                if not snapshot["configuration"] and (model := intake["defaults"]["model_id"]):
                    defaults = intake["defaults"]
                    snapshot["configuration"] = MissionConfiguration(
                        model_id=model, profile=defaults["profile"], budget_microusd=defaults["budget_microusd"],
                    ).model_dump()
                plan = await self._current_review_plan(db, sid, owner, snapshot, snapshot["objectives"])
                if not plan or plan["status"] != "current":
                    snapshot["review_plan"] = await _make_review_plan(db, sid, owner, snapshot)
                snapshot.update(status="active", intake={**intake, "confirmed_revision": snapshot["revision"]})
                return {"status": "active", "reference": reference, "plan_id": snapshot["review_plan"]["id"],
                        "configuration": snapshot["configuration"]}

            if isinstance(body, Configure):
                if snapshot["configuration"] is not None:
                    raise HTTPException(409, "Mission configuration is fixed")
                snapshot["configuration"] = body.configuration.model_dump()
                if snapshot["context"] and not awaiting_confirmation:
                    snapshot["status"] = "active"
                return {"configuration": snapshot["configuration"]}

            if isinstance(body, UpdateContext):
                context = body.context.model_dump(mode="json")
                refs = context["evidence_references"]
                _check_references(refs, await _referenced_evidence(db, sid, owner, set(refs)))
                previous = snapshot["context"] or {}
                if "document_references" not in body.context.model_fields_set:
                    context["document_references"] = previous.get("document_references", [])
                cited = context["document_references"]
                documents = {item["id"]: item for item in snapshot.get("documents", ())}
                if len(cited) != len(set(cited)) or set(cited) - documents.keys():
                    raise HTTPException(422, "Context must cite distinct documents retained in this mission")
                previous_passages = previous.get("document_passages", [])
                if "document_passages" not in body.context.model_fields_set:
                    context["document_passages"] = [item for item in previous_passages if item["document_id"] in cited]
                passages = context["document_passages"]
                locations = {(item["document_id"], item["line"], item["column"]) for item in passages}
                if len(locations) != len(passages) or any(item["document_id"] not in cited for item in passages):
                    raise HTTPException(422, "Context must cite distinct passages from its cited documents")
                new_passages = [item for item in passages if item not in previous_passages]
                readable = {doc_id: await redacted_document(db, sid, owner, documents[doc_id])
                            for doc_id in sorted({item["document_id"] for item in new_passages})}
                for item in new_passages:
                    resolve_passage(readable[item["document_id"]], item)
                context.update(provenance="operator_statement", revision=snapshot["revision"])
                snapshot.update(context=context, generation=snapshot["generation"] + 1, analyses={}, passage_analyses={})
                if snapshot.get("review_plan"):
                    snapshot["review_plan"] = {**snapshot["review_plan"], "status": "superseded"}
                if status == "draft" and snapshot["configuration"] and not awaiting_confirmation:
                    snapshot["status"] = "active"
                stopped = await self._stop_review_jobs(db, sid, owner, snapshot, status="superseded",
                                                         code="mission_inputs_changed")
                if (status == "active" and intake and intake["confirmed_revision"] is not None
                        and intake["state"] in {"ready", "evidence_only"} and snapshot["objectives"]):
                    references = {ref for refs in _review_inputs(snapshot).values() for ref in refs}
                    if len(references) <= MAX_PLAN_REFERENCES:
                        plan = await _make_review_plan(db, sid, owner, snapshot)
                        snapshot["review_plan"] = plan
                        return {"context": context, "plan_id": plan["id"], **stopped}
                return {"context": context, **stopped}

            if isinstance(body, ReviseObjective):
                objective = body.objective.model_dump()
                refs = {ref for criterion in objective["criteria"] for ref in criterion["evidence_references"]}
                evidence = await _referenced_evidence(db, sid, owner, refs)
                for criterion in objective["criteria"]:
                    _check_references(criterion["evidence_references"], evidence)
                objectives = {item["id"]: item for item in snapshot["objectives"]}
                previous = objectives.get(objective["id"], {})
                # Catalogued evidence is a citation. Satisfaction still needs separate verification.
                objective.update(revision=previous.get("revision", 0) + 1, status="unconfirmed",
                                 provenance="operator_statement")
                if previous.get("analysis_source") and previous["title"] == objective["title"]:
                    objective.update(analysis_source=previous["analysis_source"], provenance=previous["provenance"])
                prior_criteria = {item["id"]: item for item in previous.get("criteria", []) if item.get("analysis_source")}
                for criterion in objective["criteria"]:
                    saved = prior_criteria.get(criterion["id"])
                    if saved and saved["statement"] == criterion["statement"]:
                        criterion.update(analysis_source=saved["analysis_source"], provenance=saved["provenance"])
                objectives[objective["id"]] = objective
                _validate_objectives(list(objectives.values()))
                snapshot.update(objectives=list(objectives.values()),
                                generation=snapshot["generation"] + 1, analyses={}, passage_analyses={})
                if snapshot.get("review_plan"):
                    snapshot["review_plan"] = {**snapshot["review_plan"], "status": "superseded"}
                stopped = await self._stop_review_jobs(db, sid, owner, snapshot, status="superseded",
                                                         code="mission_inputs_changed")
                return {"objective": objective, **stopped}

            if isinstance(body, (CheckObjective, QueueObjectiveCheck)):
                return await self._request_objective_check(db, sid, owner, snapshot, body.objective_id,
                                                           str(body.request_id), queue=isinstance(body, QueueObjectiveCheck))

            if isinstance(body, Discussion):
                return {"text": body.text}

            if isinstance(body, PrepareReviewPlan):
                plan = await _make_review_plan(db, sid, owner, snapshot)
                snapshot["review_plan"] = plan
                stopped = await self._stop_review_jobs(db, sid, owner, snapshot, status="superseded",
                                                       code="plan_prepared_by_operator", include_checks=False)
                return {"review_plan": _review_projection(plan, snapshot["objectives"]), **stopped}

            if isinstance(body, ReviewDecision):
                plan = snapshot.get("review_plan") or {}
                if body.review_id.startswith("local-review-"):
                    if plan.get("status") != "current":
                        raise HTTPException(409, "Prepare a current review plan before recording decisions")
                    refs = {ref for task in plan["tasks"] for ref in task["evidence_references"]}
                    evidence = await _referenced_evidence(db, sid, owner, refs)
                    fingerprint, _, _, _ = await _current_plan_basis(
                        db, sid, owner, snapshot, refs, evidence, include_reasoning="reasoning_context" in plan,
                    )
                    if fingerprint != plan["fingerprint"]:
                        raise HTTPException(409, "Saved plan inputs changed. Prepare a new review plan.")
                    decision, tasks = _decided_reviews(plan["tasks"], body)
                    snapshot["review_plan"] = {**plan, "tasks": tasks}
                    return {"review": decision, "review_plan_id": plan["id"]}
                for role, analysis in snapshot["analyses"].items():
                    proposals = analysis.get("proposed_reviews", [])
                    if any(proposal["id"] == body.review_id for proposal in proposals):
                        decision, reviews = _decided_reviews(proposals, body)
                        snapshot["analyses"] = {**snapshot["analyses"], role: {**analysis, "proposed_reviews": reviews}}
                        return {"review": decision, "role": role, "analysis_revision": analysis["revision"]}
                raise HTTPException(409, "Saved review is missing or already decided")

            if kind == "mission_paused" and status == "active":
                destination = "paused"
            elif kind == "mission_resumed" and status == "paused":
                destination = "active"
            elif kind == "mission_cancelled":
                destination = "cancelled"
            else:
                raise HTTPException(409, "Invalid mission transition")
            snapshot.update(status=destination, generation=snapshot["generation"] + 1)
            if destination == "cancelled" and snapshot.get("review_plan"):
                snapshot["review_plan"] = {**snapshot["review_plan"], "status": "cancelled"}
            stopped = (await self._stop_review_jobs(db, sid, owner, snapshot, status="cancelled",
                                                      code=f"mission_{destination}")
                       if destination in {"cancelled", "paused"} else {})
            return {"status": destination, **stopped}

        request_id = str(body.request_id)
        correlation_id = (str(body.analysis_request_id)
                          if isinstance(body, (ReconcileAnalysis, AdoptAnalysisObjective)) else request_id)
        operation = body.model_dump(mode="json", exclude={"type", "request_id", "expected_revision"})
        if isinstance(body, UpdateContext):
            for field in ("document_references", "document_passages"):
                if field not in body.context.model_fields_set:
                    operation["context"].pop(field)
        return await self._write(sid, owner, request_id, correlation_id, body.type, body.expected_revision,
                                 operation, apply)

    async def _save_conversation_objective(self, db: AsyncSession, sid: str, owner: str, snapshot: dict,
                                           goal: dict) -> dict:
        objectives = {item["id"]: item for item in snapshot["objectives"]}
        objectives[goal["id"]] = goal
        updated = list(objectives.values())
        _validate_objectives(updated)
        snapshot.update(objectives=updated,
                        generation=snapshot["generation"] + 1, analyses={}, passage_analyses={})
        stopped = await self._stop_review_jobs(db, sid, owner, snapshot, status="superseded",
                                               code="mission_inputs_changed")
        if snapshot["intake"]["state"] in {"ready", "evidence_only"}:
            snapshot["review_plan"] = await _make_review_plan(db, sid, owner, snapshot)
        return {"objective": goal, "plan_id": (snapshot.get("review_plan") or {}).get("id"), **stopped}

    async def _check_archive_integrity(self, db: AsyncSession, sid: str, owner: str, snapshot: dict,
                                       body: CheckArchiveIntegrity) -> dict:
        intake = snapshot.get("intake")
        if snapshot["status"] != "active" or not intake or intake["confirmed_revision"] is None:
            raise HTTPException(409, "Confirm and start the conversation review before checking an archive")
        capture_id = str(body.capture_id)
        reference = evidence_id(sid, "chat", capture_id)
        entry = (await _referenced_evidence(db, sid, owner, {reference})).get(reference)
        change = {}
        if entry is None:
            entry = await team_store.record_har_evidence_locked(db, sid, owner, capture_id)
            change["evidence"] = _remember_evidence(snapshot, entry)
        if (entry.get("source_kind"), entry.get("source_id"), entry.get("provenance")) != ("chat", capture_id, HAR_SOURCE):
            raise HTTPException(409, "The catalog entry is not a saved HTTP archive capture")

        objectives = {goal["id"]: goal for goal in snapshot["objectives"]}
        primary = objectives.get(mission_context.PRIMARY_OBJECTIVE)
        criterion = {**Criterion(
            id="archive-integrity", check="retained_har_integrity", evidence_references=[reference],
            statement="The retained capture metadata matches its saved digest and seal.",
        ).model_dump(), "provenance": "operator_selected_evidence"}
        objective_id = f"archive-integrity-{capture_id}"
        if primary and primary["criteria"] == [criterion]:
            objective_id = primary["id"]
        goal = objectives.get(objective_id)
        if goal and goal["criteria"] != [criterion]:
            raise HTTPException(409, "Check this archive from its edited objective in Objectives")
        if goal is None:
            if (primary and len(primary["criteria"]) == 1 and not primary["dependencies"]
                    and primary["criteria"][0].get("provenance") == "session_default"
                    and mission_context.requests_archive_integrity(primary["title"])):
                goal = {"id": primary["id"], "title": primary["title"], "provenance": primary["provenance"],
                        "revision": primary["revision"] + 1}
                if primary.get("analysis_source"):
                    goal["analysis_source"] = primary["analysis_source"]
            else:
                goal = {"id": objective_id, "title": "Verify retained HTTP capture integrity",
                        "provenance": "operator_selected_evidence", "revision": 1}
            goal.update(criteria=[criterion], dependencies=[], status="unconfirmed")
            change.update(await self._save_conversation_objective(db, sid, owner, snapshot, goal))
        change.update(await self._request_objective_check(db, sid, owner, snapshot, goal["id"], str(body.request_id),
                                                         queue=settings.MISSION_REVIEW_QUEUE_ENABLED))
        return change

    async def _adopt_analysis_objective(self, db: AsyncSession, sid: str, owner: str, snapshot: dict,
                                        body: AdoptAnalysisObjective) -> dict:
        primary = next((goal for goal in snapshot["objectives"] if goal["id"] == mission_context.PRIMARY_OBJECTIVE), None)
        if snapshot["status"] != "active" or not snapshot.get("intake") or primary is None:
            raise HTTPException(409, "Start the conversation review before applying analysis quotes")
        context = snapshot["context"]
        request = str(body.analysis_request_id)
        result = self._description_result(snapshot, body.role, request)
        if result is None:
            raise HTTPException(409, "The analysis has changed. Review the current result before applying quotes.")
        description = await self._consented_description(db, sid, owner, result, context)
        extraction = result["extraction"]
        title = _selected_quote(extraction, "objectives", body.objective_index, description)
        if len(set(body.criterion_indices)) != len(body.criterion_indices):
            raise HTTPException(422, "Select each criterion once")
        source = {"request_id": request, "model_id": result["model_id"], "role": result["role"],
                  "context_revision": result["context_revision"], "analysis_revision": result["revision"]}
        provenance = "operator_adopted_analysis"
        criteria = list(primary["criteria"])
        existing = {item["statement"] for item in criteria if item.get("provenance") != "session_default"}
        additions = []
        for index in body.criterion_indices:
            statement = _selected_quote(extraction, "success_criteria", index, description)
            if statement not in existing:
                item = Criterion(id=f"quote-{_derived(body.analysis_request_id, str(index))}",
                                 statement=statement).model_dump()
                additions.append({**item, "provenance": provenance,
                                  "analysis_source": {**source, "quote_index": index}})
                existing.add(statement)
        if title == primary["title"] and not additions:
            raise HTTPException(409, "The selected objective and criteria are already saved")
        if additions:
            criteria = [item for item in criteria if item.get("provenance") != "session_default"] + additions
        if len(criteria) > 12:
            raise HTTPException(422, "This objective can hold 12 criteria. Edit the objective to make room.")
        if len({item["id"] for item in criteria}) != len(criteria):
            raise HTTPException(409, "A selected quote already has a criterion identity in the objective")
        goal = {"id": primary["id"], "title": title, "criteria": criteria, "dependencies": primary["dependencies"],
                "status": "unconfirmed", "revision": primary["revision"] + 1, "provenance": provenance,
                "analysis_source": {**source, "quote_index": body.objective_index}}
        return await self._save_conversation_objective(db, sid, owner, snapshot, goal)

    async def _conversation_message(self, db: AsyncSession, sid: str, owner: str, snapshot: dict, text: str) -> dict:
        change = {"text": text[:4000], "reply": "note_saved"}
        intake = snapshot.get("intake")
        if intake is None:
            return change
        if text.casefold().rstrip(" .?!") in mission_context.STATUS_QUESTIONS:
            goals = await self._current_objectives(db, sid, owner, snapshot["objectives"])
            verified = sum(goal["status"] == "verified" for goal in goals)
            objective_check_queued = any(check["status"] == "queued"
                                         for check in snapshot.get("objective_checks", {}).values())
            reply = [f"{verified} of {len(goals)} objectives verified."]
            if intake["confirmed_revision"] is None:
                reply.append("The review is awaiting your confirmation.")
            else:
                plan = await self._current_review_plan(db, sid, owner, snapshot, goals)
                reply.extend(_review_status_guidance(snapshot, plan, verified < len(goals),
                                                    objective_check_queued=objective_check_queued))
            if objective_check_queued:
                reply.append("An evidence check is queued.")
            analysis_status = (snapshot.get("analysis_request") or {}).get("status")
            if analysis_status == "pending":
                reply.append("Model analysis is pending.")
            elif analysis_status == "unknown":
                reply.append("Model usage is unknown and needs reconciliation.")
            return {**change, "reply": "review_status", "reply_text": " ".join(reply)}
        title = mission_context.objective_revision(text)
        if title is not None:
            if not title or len(title) > 500:
                raise HTTPException(422, "Include an objective of 1 to 500 characters after the request to change it")
            goals = snapshot["objectives"]
            previous = next(goal for goal in goals if goal["id"] == mission_context.PRIMARY_OBJECTIVE)
            if title == previous["title"]:
                return {**change, "reply": "objective_unchanged"}
            goal = {**_conversation_goal(title, previous["revision"] + 1), "dependencies": previous["dependencies"]}
            revised = await self._save_conversation_objective(db, sid, owner, snapshot, goal)
            return {**change, "reply": "objective_revised", **revised}

        if snapshot["status"] != "draft" or intake["state"] == "evidence_only":
            return change
        if (intake["state"] == "ready" and not mission_context.ASSET_CHOICE.fullmatch(text.rstrip(" ."))
                and text.casefold().rstrip(" .") not in mission_context.EVIDENCE_ONLY):
            return change
        resolution = await mission_context.resolve_asset(db, owner, text, None, choosing=True)
        if intake["state"] == "ready" and resolution.get("reference") == intake.get("reference"):
            return {**change, "reply": "reference_unchanged"}
        new_intake = {key: value for key, value in intake.items() if key not in mission_context.RECORD_INFO}
        saved_defaults = {**intake["defaults"]}
        if reference := resolution.get("reference"):
            saved_defaults.update(profile=reference["profile"], profile_source="saved_scope_record")
        elif saved_defaults["profile_source"] == "saved_scope_record":
            saved_defaults.update(profile=intake["profile_hint"] or "assistance",
                                  profile_source="inferred_from_message" if intake["profile_hint"] else "session_default")
        new_intake.update(**resolution, revision=snapshot["revision"], defaults=saved_defaults)
        context = {**snapshot["context"], "revision": snapshot["revision"]}
        snapshot.update(intake=new_intake, context=context, generation=snapshot["generation"] + 1,
                        analyses={}, passage_analyses={})
        stopped = await self._stop_review_jobs(db, sid, owner, snapshot, status="superseded",
                                               code="mission_inputs_changed")
        plan = snapshot.get("review_plan")
        if resolution["state"] in {"ready", "evidence_only"}:
            # The reference is context, so a changed association requires a new review plan and decisions.
            snapshot["review_plan"] = await _make_review_plan(db, sid, owner, snapshot)
        elif plan:
            snapshot["review_plan"] = {**plan, "status": "superseded"}
        return {**change, "reply": "reference_resolved" if resolution.get("reference") else resolution["state"],
                "intake": new_intake, "plan_id": (snapshot.get("review_plan") or {}).get("id"), **stopped}

    async def claim_analysis(self, sid: str, owner: str, request_id: uuid.UUID,
                             expected_revision: int, role: Role = "planner", *, excerpt_sha256: str) -> dict:
        receipt, _ = await self._claim_analysis(sid, owner, request_id, expected_revision, role, excerpt_sha256)
        return receipt

    async def claim_passage_analysis(self, sid: str, owner: str, request_id: uuid.UUID,
                                     expected_revision: int, role: Role, passage: PassageReference) -> tuple[dict, str | None]:
        return await self._claim_analysis(sid, owner, request_id, expected_revision, role, passage.sha256,
                                          passage.model_dump(mode="json"))

    @staticmethod
    async def analysis_passage_locked(db: AsyncSession, sid: str, owner: str, snapshot: dict, reference: dict) -> str:
        text = await MissionCognition._read_cited_document(db, sid, owner, snapshot, reference)
        return resolve_passage(text, reference)["text"]

    @staticmethod
    async def _read_cited_document(db: AsyncSession, sid: str, owner: str, snapshot: dict, reference: dict) -> str:
        if reference not in (snapshot.get("context") or {}).get("document_passages", ()):
            raise HTTPException(409, "The passage is no longer cited in the current mission context")
        details = next((item for item in snapshot.get("documents", ()) if item["id"] == reference["document_id"]), None)
        if details is None:
            raise HTTPException(409, "The cited document is unavailable")
        return await redacted_document(db, sid, owner, details)

    async def _claim_analysis(self, sid: str, owner: str, request_id: uuid.UUID, expected_revision: int,
                              role: Role, excerpt_sha256: str, reference: dict | None = None) -> tuple[dict, str | None]:
        excerpt = None

        async def claim(db: AsyncSession, snapshot: dict) -> dict:
            nonlocal excerpt
            if snapshot["status"] != "active" or not snapshot["configuration"] or not snapshot["context"]:
                raise HTTPException(409, "Set a model and mission context before analysis")
            await mission_context.require_reference_sharing(db, owner, snapshot.get("intake"))
            previous = snapshot["analysis_request"] or {}
            if previous.get("status") in {"pending", "unknown"}:
                raise HTTPException(409, "Previous model request needs reconciliation")
            if reference is None:
                context_digest = hashlib.sha256(snapshot["context"]["description"].encode()).hexdigest()
                if excerpt_sha256 != context_digest:
                    raise HTTPException(409, "The shared excerpt no longer matches the saved mission context")
            else:
                excerpt = await self.analysis_passage_locked(db, sid, owner, snapshot, reference)
            reservation = {"id": str(request_id), "role": role, "status": "pending",
                           "generation": snapshot["generation"],
                           "model_id": snapshot["configuration"]["model_id"],
                           "excerpt_sha256": excerpt_sha256}
            if reference is not None:
                reservation["passage"] = reference
            snapshot["analysis_request"] = reservation
            return {key: value for key, value in reservation.items() if key != "excerpt_sha256"}

        operation = {"role": role, "excerpt_sha256": excerpt_sha256}
        if reference is not None:
            operation["passage"] = reference
        receipt = await self._write(sid, owner, str(request_id), str(request_id), "analysis_requested",
                                    expected_revision, operation, claim)
        return receipt, excerpt

    async def _store_passage_analysis(self, db: AsyncSession, sid: str, owner: str, snapshot: dict,
                                      pending: dict, analysis: PassageAnalysis) -> dict | None:
        from llm.mission_understanding import restore_extraction

        try:
            excerpt = await self.analysis_passage_locked(db, sid, owner, snapshot, pending["passage"])
        except HTTPException as error:
            if error.status_code != 409:
                raise
            return None
        restore_extraction(analysis.spans, excerpt)
        record = {"role": analysis.role, "model_id": analysis.model_id, "passage": pending["passage"],
                  "revision": snapshot["revision"], "request_id": pending["id"], "status": "unconfirmed",
                  "context_revision": snapshot["context"]["revision"], "provenance": "model_excerpt"}
        snapshot["passage_analyses"] = {**snapshot.get("passage_analyses", {}),
                                       analysis.role: {**record, "spans": analysis.spans}}
        return record

    async def passage_analysis(self, sid: str, owner: str, role: Role, request_id: uuid.UUID) -> dict:
        from llm.mission_understanding import restore_extraction

        async with async_session() as db:
            await owned_engagement(db, sid, owner, read_only=True)
            snapshot = await self.analysis_state_locked(db, sid, owner) or {}
            record = snapshot.get("passage_analyses", {}).get(role)
            if record is None or record["request_id"] != str(request_id):
                raise HTTPException(404, "Passage analysis is no longer current")
            reference = record["passage"]
            text = await self._read_cited_document(db, sid, owner, snapshot, reference)
            source = resolve_passage(text, reference, include_context=True)
            try:
                extraction = restore_extraction(record["spans"], source["text"])
            except (KeyError, TypeError, ValueError):
                raise HTTPException(409, "The saved analysis no longer matches its passage") from None
            return {**{key: value for key, value in record.items() if key != "spans"}, "extraction": extraction,
                    "source": {key: source[key] for key in ("text", "before", "after")}}

    @staticmethod
    def _description_result(snapshot: dict, role: Role, request: str) -> dict | None:
        record = _role_analyses(snapshot).get(role) or {}
        context = snapshot.get("context") or {}
        if (record.get("request_id") == request and record.get("extraction")
                and record.get("context_revision") == context.get("revision")):
            return record
        return None

    @staticmethod
    async def _consented_description(db: AsyncSession, sid: str, owner: str, record: dict, context: dict) -> str:
        data = await _stored_event_data(db, sid, owner, record["request_id"])
        claim = data.get("snapshot", {}).get("analysis_request") or {}
        description = context["description"]
        if (data.get("type") != "analysis_requested" or claim.get("id") != record["request_id"]
                or claim.get("role") != record["role"] or claim.get("model_id") != record["model_id"]
                or claim.get("passage") or claim.get("excerpt_sha256") != hashlib.sha256(description.encode()).hexdigest()):
            raise HTTPException(409, "The saved analysis no longer matches its description")
        return description

    async def description_analysis(self, sid: str, owner: str, role: Role, request_id: uuid.UUID) -> dict:
        request = str(request_id)
        async with async_session() as db:
            await owned_engagement(db, sid, owner, read_only=True)
            snapshot = await self.analysis_state_locked(db, sid, owner) or {}
            record = self._description_result(snapshot, role, request)
            historical = record is None
            if historical:
                source = next((item for goal in snapshot.get("objectives", []) for item in _adopted_sources(goal)
                               if item["request_id"] == request and item["role"] == role), None)
                if source is None:
                    raise HTTPException(404, "Description analysis is no longer current")
                data = await _stored_event_data(db, sid, owner, _derived(request_id, "settled"))
                snapshot = data.get("snapshot") or {}
                record = self._description_result(snapshot, role, request)
                if (data.get("type") != "analysis_recorded" or record is None
                        or record["model_id"] != source["model_id"] or record["revision"] != source["analysis_revision"]
                        or record["context_revision"] != source["context_revision"]):
                    raise HTTPException(409, "The adopted source could not be verified against its saved analysis")
            description = await self._consented_description(db, sid, owner, record, snapshot["context"])
            return {**record, "source": {"text": description}, **({"historical": True} if historical else {})}

    async def _settle(self, sid: str, owner: str, request_id: uuid.UUID,
                      analysis: Analysis | PassageAnalysis | None, code: str | None, unknown: bool) -> dict:
        async def settle(db: AsyncSession, snapshot: dict) -> dict:
            previous = snapshot["analysis_request"] or {}
            if previous.get("id") != str(request_id) or previous.get("status") != "pending":
                raise HTTPException(409, "Model request is not pending")
            current = snapshot["status"] == "active" and snapshot["generation"] == previous["generation"]
            status = "unknown" if unknown else "failed"
            passage_result = None
            if analysis is not None:
                if analysis.role != previous["role"] or analysis.model_id != previous["model_id"]:
                    raise HTTPException(409, "Model result does not match the request")
                if isinstance(analysis, PassageAnalysis) != bool(previous.get("passage")):
                    raise HTTPException(409, "Model result source does not match the request")
            if isinstance(analysis, PassageAnalysis):
                if current:
                    passage_result = await self._store_passage_analysis(db, sid, owner, snapshot, previous, analysis)
                status = "recorded" if passage_result else "superseded"
            elif analysis is not None:
                result = analysis.model_dump()
                proposals = (*result["hypotheses"], *result["proposed_reviews"])
                refs = {ref for item in proposals for ref in item["evidence_references"]}
                evidence = await _referenced_evidence(db, sid, owner, refs)
                for item in proposals:
                    _check_references(item["evidence_references"], evidence)
                if any(item["id"].startswith("local-review-") for item in result["proposed_reviews"]):
                    raise HTTPException(422, "Model review proposal uses a reserved identity")
                _check_dependencies(result["proposed_reviews"])
                status = "recorded" if current else "superseded"
                if current:
                    result.update(provenance="model_hypothesis", revision=snapshot["revision"],
                                  context_revision=snapshot["context"]["revision"],
                                  request_id=str(request_id), status="unconfirmed")
                    review_ids = {item["id"]: f"model-review-{_derived(request_id, item['id'])}"
                                  for item in result["proposed_reviews"]}
                    result["proposed_reviews"] = [
                        {**item, "id": review_ids[item["id"]], "status": "awaiting_review",
                         "dependencies": [review_ids[ref] for ref in item["dependencies"]]}
                        for item in result["proposed_reviews"]
                    ]
                    snapshot["analyses"] = {**snapshot["analyses"], analysis.role: result}
            resolution = {**previous, "status": status, "code": code}
            snapshot["analysis_request"] = resolution
            change = {"request": {key: value for key, value in resolution.items() if key != "excerpt_sha256"}}
            if passage_result is not None:
                change["passage_analysis"] = passage_result
            return change

        operation = {"analysis": analysis.model_dump(mode="json") if analysis else None,
                     "code": code, "unknown": unknown}
        kind = "analysis_recorded" if analysis else "analysis_failed"
        return await self._write(sid, owner, _derived(request_id, "settled"), str(request_id),
                                 kind, None, operation, settle, origin="openrouter")

    async def record_analysis(self, sid: str, owner: str, request_id: uuid.UUID,
                              analysis: Analysis | dict) -> dict:
        return await self._settle(sid, owner, request_id, Analysis.model_validate(analysis), None, False)

    async def record_passage_analysis(self, sid: str, owner: str, request_id: uuid.UUID,
                                      analysis: PassageAnalysis) -> dict:
        return await self._settle(sid, owner, request_id, analysis, None, False)

    async def fail_analysis(self, sid: str, owner: str, request_id: uuid.UUID,
                            code: str, *, unknown: bool = False) -> dict:
        return await self._settle(sid, owner, request_id, None, code, unknown)


mission_cognition = MissionCognition()
