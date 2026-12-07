"""The mission projection reuses the owner-bound team transaction and evidence catalog."""
import copy
import hashlib
import uuid
from types import SimpleNamespace
from unittest.mock import AsyncMock, patch

from fastapi import HTTPException
from pydantic import TypeAdapter, ValidationError

from memory.database_models import MissionReviewJob
from memory.mission_cognition import (
    COGNITION_EVENT, OPEN_EVIDENCE_CONFLICTS, MissionCognition, MissionMutation, _review_projection,
)
from memory.mission_documents import MAX_DOCUMENTS, DocumentInput
from memory.team_tasks import TeamStore, digest
from memory.traffic_observations import HAR_SOURCE, canonical, evidence_cipher, har_metadata_content
from tests.support import OfflineCase


class MissionCognitionTest(OfflineCase):
    async def asyncSetUp(self):
        await super().asyncSetUp()
        self.rows: dict[str, list[dict]] = {}
        self.pending = []
        self.review_only = True

        async def commit():
            for row in self.pending:
                if isinstance(row, MissionReviewJob):
                    continue
                self.rows.setdefault(row.session_id, []).append({**copy.deepcopy(row.metadata_),
                                                                "_decision_type": row.decision_type})
            self.pending.clear()

        async def owned(db, sid, owner, **kwargs):
            if (sid, owner) not in {("one", "owner"), ("two", "other")}:
                raise HTTPException(404, "Mission not found")
            return SimpleNamespace(id=sid, user_id=owner, scope={"review_only": self.review_only})

        async def receipt(query):
            params = query.compile().params
            sid, event_id = params["session_id_1"], params["id_1"]
            return copy.deepcopy(next((row for row in self.rows.get(sid, []) if row["id"] == event_id), None))

        async def rows(db, sid, owner, limit, **kwargs):
            current = [row for row in self.rows.get(sid, []) if row.get("_decision_type") == COGNITION_EVENT]
            return copy.deepcopy(current[::-1][:limit])

        async def latest_records(db, sid, owner, collection, limit, *, identities=None, internal_reviews=False, open_conflicts_for=None,
                                 open_hypotheses_for=None):
            latest = {row["entity_id"]: row["data"] for row in self.rows.get(sid, [])
                      if row["collection"] == collection and (identities is None or row["entity_id"] in identities)}
            if open_conflicts_for is not None:
                latest = {key: data for key, data in latest.items() if data["disposition"] in OPEN_EVIDENCE_CONFLICTS
                          and open_conflicts_for.intersection(data["evidence_references"])}
            if open_hypotheses_for is not None:
                latest = {key: data for key, data in latest.items() if data["state"] in {
                    "OBSERVED", "HYPOTHESIZED", "PLANNED", "TESTED", "INCONCLUSIVE",
                } and open_hypotheses_for.intersection(data["supporting_evidence"])}
            if internal_reviews:
                latest = {key: data for key, data in latest.items() if data.get("internal_review") in {"analyze", "challenge"}}
            return copy.deepcopy(list(latest.values())[:limit])

        self.db = SimpleNamespace(add=self.pending.append, commit=AsyncMock(side_effect=commit),
                                  scalar=AsyncMock(side_effect=receipt))
        cm = AsyncMock()
        cm.__aenter__.return_value = self.db
        self.enterContext(patch("memory.mission_cognition.async_session", return_value=cm))
        self.enterContext(patch("memory.mission_cognition.owned_engagement", AsyncMock(side_effect=owned)))
        self.enterContext(patch("memory.mission_cognition._latest_records", AsyncMock(side_effect=latest_records)))
        self.enterContext(patch.object(TeamStore, "_events", AsyncMock(side_effect=AssertionError("History scan"))))
        self.head = self.enterContext(patch.object(MissionCognition, "_rows", AsyncMock(side_effect=rows)))
        self.store = MissionCognition()
        self.parser = TypeAdapter(MissionMutation)
        self.brief = "Examiner les contrôles des pièces jointes."

    async def change(self, kind, revision, *, request=None, sid="one", owner="owner", **data):
        body = self.parser.validate_python({
            "type": kind, "request_id": request or uuid.uuid4(), "expected_revision": revision, **data,
        })
        return await self.store.mutate(sid, owner, body)

    async def initialize_mission(self):
        await self.change("configure", 0, configuration={
            "model_id": "vendor/model", "budget_microusd": 0, "profile": "audit",
        })
        await self.change("context_updated", 1, context={"description": self.brief, "language": "fr"})

    def latest(self):
        row = next(row for row in reversed(self.rows["one"]) if row.get("_decision_type") == COGNITION_EVENT)
        return row["data"]["snapshot"]

    def claim(self, request, revision=2, role="planner"):
        return self.store.claim_analysis(
            "one", "owner", request, revision, role,
            excerpt_sha256=hashlib.sha256(self.brief.encode()).hexdigest(),
        )

    async def test_replay_conflict_and_fixed_model_selection(self):
        request = uuid.uuid4()
        configuration = {"model_id": "vendor/model", "budget_microusd": 0, "profile": "audit"}
        event = await self.change("configure", 0, request=request, configuration=configuration)
        self.head.assert_awaited_once_with(self.db, "one", "owner", 1)
        self.head.reset_mock()
        replay = await self.change("configure", 0, request=request, configuration=configuration)
        self.head.assert_not_awaited()
        self.assertEqual(event["id"], replay["id"])
        self.assertTrue(replay["duplicate"])
        self.assertEqual(event["schema_version"], 1)
        self.assertEqual(event["mission_id"], "one")
        with self.assertRaises(HTTPException):
            await self.change("configure", 1, request=request, configuration=configuration)
        with self.assertRaises(HTTPException):
            await self.change("configure", 1, configuration={**configuration, "model_id": "vendor/alternate"})
        with self.assertRaises(HTTPException):
            await self.change("context_updated", 0, context={"description": self.brief, "language": "fr"})
        self.assertEqual(self.latest()["configuration"], configuration)
        self.assertEqual(len(self.rows["one"]), 1)

    async def test_unknown_result_blocks_new_requests_and_duplicate_does_not_reopen(self):
        await self.initialize_mission()
        request = uuid.uuid4()
        first = await self.claim(request)
        self.assertEqual(first["data"]["status"], "pending")
        self.assertNotIn("excerpt_sha256", first["data"])
        self.assertEqual(await self.claim(request), {**first, "duplicate": True})
        with self.assertRaises(HTTPException):
            await self.store.claim_analysis("one", "owner", request, 2, "planner", excerpt_sha256="changed")
        with self.assertRaises(HTTPException):
            await self.claim(uuid.uuid4(), revision=3)
        failure = await self.store.fail_analysis("one", "owner", request, "timeout", unknown=True)
        self.assertEqual(failure["data"]["request"]["status"], "unknown")
        with self.assertRaises(HTTPException):
            await self.claim(uuid.uuid4(), revision=4)
        self.assertTrue((await self.claim(request))["duplicate"])
        self.assertEqual(len(self.rows["one"]), 4)

    async def test_revised_context_fences_late_result_and_pinned_model(self):
        await self.initialize_mission()
        request = uuid.uuid4()
        await self.claim(request)
        await self.change("context_updated", 3, context={"description": "Nouvelle demande.", "language": "fr"})
        result = {"role": "planner", "model_id": "vendor/model", "summary": "Éléments à vérifier."}
        with self.assertRaises(HTTPException):
            await self.store.record_analysis("one", "owner", request, {**result, "model_id": "vendor/alternate"})
        event = await self.store.record_analysis("one", "owner", request, result)
        self.assertEqual(event["data"]["request"]["status"], "superseded")
        self.assertEqual(self.latest()["analyses"], {})
        self.assertEqual((await self.store.record_analysis("one", "owner", request, result))["duplicate"], True)

    async def test_objective_dependencies_and_foreign_references_are_rejected(self):
        await self.initialize_mission()
        goal = {"id": "main", "title": "Review saved findings",
                "criteria": [{"id": "evidence", "statement": "Cite the source"}]}
        with self.assertRaises(HTTPException) as cycle:
            await self.change("objective_revised", 2, objective={**goal, "dependencies": ["main"]})
        self.assertEqual(cycle.exception.status_code, 422)
        foreign = {**goal, "criteria": [{**goal["criteria"][0], "evidence_references": ["foreign"]}]}
        with self.assertRaises(HTTPException) as missing:
            await self.change("objective_revised", 2, objective=foreign)
        self.assertEqual(missing.exception.status_code, 422)
        with self.assertRaises(HTTPException) as forbidden:
            await self.change("objective_revised", 2, sid="one", owner="other", objective=goal)
        self.assertEqual(forbidden.exception.status_code, 404)
        event = await self.change("objective_revised", 2, objective=goal)
        self.assertEqual(event["data"]["objective"]["status"], "unconfirmed")

    async def test_review_decision_is_human_record_without_execution_authority(self):
        await self.initialize_mission()
        request = uuid.uuid4()
        await self.claim(request, role="reviewer")
        analysis = {
            "role": "reviewer", "model_id": "vendor/model", "summary": "Review of local information",
            "proposed_reviews": [{"id": "review-1", "purpose": "Read the retained evidence summary",
                                  "completion_criteria": ["Identify missing information"]}],
        }
        await self.store.record_analysis("one", "owner", request, analysis)
        analysis_revision = self.latest()["analyses"]["reviewer"]
        self.assertEqual(analysis_revision["status"], "unconfirmed")
        original, = analysis_revision["proposed_reviews"]
        self.assertEqual(original["status"], "awaiting_review")
        planner_request = uuid.uuid4()
        await self.claim(planner_request, revision=4)
        await self.store.record_analysis("one", "owner", planner_request, {**analysis, "role": "planner"})
        planner_review, = self.latest()["analyses"]["planner"]["proposed_reviews"]
        self.assertNotEqual(planner_review["id"], original["id"])
        decision = await self.change("review_decided", 6, review_id=original["id"], decision="approved")
        self.assertEqual(decision["origin"], "operator")
        self.assertEqual(decision["data"]["role"], "reviewer")
        results = self.latest()["analyses"]
        self.assertEqual(results["reviewer"]["proposed_reviews"][0]["status"], "approved")
        self.assertEqual(results["planner"]["proposed_reviews"][0]["status"], "awaiting_review")
        graph = self.store._reasoning_graph(self.latest(), [], [], 100)
        self.assertEqual({node["role"] for node in graph["nodes"] if node["kind"] == "role_analysis"}, {"planner", "reviewer"})
        self.assertEqual({row["collection"] for row in self.rows["one"]}, {"mission_cognition"})
        with self.assertRaises(ValidationError):
            await self.change("review_decided", 7, review_id=original["id"], decision="approved", target="external")
        rerun = uuid.uuid4()
        await self.claim(rerun, revision=7)
        await self.store.record_analysis("one", "owner", rerun, {**analysis, "role": "planner"})
        self.assertEqual(self.latest()["analyses"]["reviewer"], results["reviewer"])
        self.assertEqual(self.latest()["analyses"]["planner"]["request_id"], str(rerun))
        current_planner_review, = self.latest()["analyses"]["planner"]["proposed_reviews"]
        with self.assertRaises(HTTPException):
            await self.change("review_decided", 9, review_id=planner_review["id"], decision="approved")
        await self.change("context_updated", 9, context={"description": "Contexte révisé.", "language": "fr"})
        self.assertEqual(self.latest()["analyses"], {})
        with self.assertRaises(HTTPException):
            await self.change("review_decided", 10, review_id=current_planner_review["id"], decision="approved")

    async def test_previous_snapshot_with_one_analysis_carries_it_forward(self):
        await self.initialize_mission()
        request = uuid.uuid4()
        await self.claim(request)
        await self.store.record_analysis("one", "owner", request, {
            "role": "planner", "model_id": "vendor/model", "summary": "Retained planning findings",
        })
        legacy_snapshot = self.latest()
        legacy_snapshot["last_analysis"] = legacy_snapshot.pop("analyses")["planner"]
        await self.change("discussion_added", 4, text="Keep the earlier planning analysis.")
        self.assertEqual(self.latest()["analyses"], {"planner": legacy_snapshot["last_analysis"]})
        self.assertNotIn("last_analysis", self.latest())

    async def test_conversation_adopts_only_selected_current_quotes_with_a_traceable_plan(self):
        self.brief = "Relire le rapport. Comparer les preuves de sauvegarde. Citer le journal de contrôle."
        intake = {"state": "evidence_only", "confirmed_revision": None, "defaults": {
            "model_id": "vendor/model", "profile": "audit", "budget_microusd": 0,
        }}
        with patch("memory.mission_context.prepare", AsyncMock(return_value=intake)):
            await self.store.record_creation(self.db, "one", "owner", uuid.uuid4(), self.brief)
        await self.db.commit()
        await self.change("conversation_review_started", 1)
        prior = self.latest()["objectives"][0]
        await self.change("objective_revised", 2, objective={
            "id": prior["id"], "title": prior["title"],
            "criteria": [{"id": "authored", "statement": "Conserver le rapport d’origine."}],
        })
        await self.change("review_plan_prepared", 3)
        plan = self.latest()["review_plan"]
        task, = plan["tasks"]
        await self.change("review_decided", 4, review_id=task["id"], decision="approved")

        request = uuid.uuid4()
        await self.claim(request, revision=5)
        await self.store.record_analysis("one", "owner", request, {
            "role": "planner", "model_id": "vendor/model", "summary": "Relire le rapport.",
            "extraction": {"objectives": ["Relire le rapport.", "Comparer les preuves de sauvegarde."],
                           "success_criteria": ["Citer le journal de contrôle.", "Invented quote."]},
        })
        adoption = {"analysis_request_id": request, "role": "planner", "objective_index": 1,
                    "criterion_indices": [0]}
        with self.assertRaises(HTTPException) as fabricated:
            await self.change("analysis_objective_adopted", 7, **{**adoption, "criterion_indices": [1]})
        self.assertEqual(fabricated.exception.status_code, 409)
        self.assertEqual(self.latest()["revision"], 7)

        decision = uuid.uuid4()
        accepted = await self.change("analysis_objective_adopted", 7, request=decision, **adoption)
        self.assertTrue((await self.change("analysis_objective_adopted", 7, request=decision, **adoption))["duplicate"])
        with self.assertRaises(HTTPException):
            await self.change("analysis_objective_adopted", 8, **adoption)
        objective = accepted["data"]["objective"]
        authored, criterion = objective["criteria"]
        self.assertEqual(authored["statement"], "Conserver le rapport d’origine.")
        self.assertEqual(objective["title"], "Comparer les preuves de sauvegarde.")
        self.assertEqual(criterion["statement"], "Citer le journal de contrôle.")
        self.assertEqual(criterion["check"], "human_review")
        self.assertEqual(objective["analysis_source"]["request_id"], str(request))
        self.assertEqual(self.latest()["review_plan"]["reflection"]["previous_plan_id"], plan["id"])
        self.assertEqual(self.latest()["review_plan"]["tasks"][0]["status"], "awaiting_review")
        self.assertEqual(self.latest()["analyses"], {})
        archive = await self.store.description_analysis("one", "owner", "planner", request)
        self.assertTrue(archive["historical"])
        self.assertEqual(archive["source"]["text"], self.brief)
        graph = await self.store.graph("one", "owner", "reasoning")
        self.assertTrue(any(node["kind"] == "adopted_analysis" and node["request_id"] == str(request)
                            for node in graph["nodes"]))
        previous_plan = self.latest()["review_plan"]
        previous_task, = previous_plan["tasks"]
        await self.change("review_decided", 8, review_id=previous_task["id"], decision="approved")
        for sequence, identity in enumerate(("register", "report"), start=1):
            self.rows["one"].append({"collection": "evidence", "entity_id": identity, "data": {"id": identity},
                                     "sequence": sequence, "id": str(uuid.uuid4())})
        conflict = {"id": "restore-discrepancy", "revision": 1, "disposition": "pending",
                    "evidence_references": ["register", "report"]}
        self.rows["one"].append({"collection": "evidence_conflicts", "entity_id": conflict["id"], "data": conflict,
                                 "sequence": 1, "id": str(uuid.uuid4())})

        correction = {"description": "Comparer le rapport et le registre.", "language": "fr",
                      "evidence_references": ["register", "report"]}
        request_id = uuid.uuid4()
        saved = await self.change("context_updated", 9, request=request_id, context=correction)
        replay = await self.change("context_updated", 9, request=request_id, context=correction)
        self.assertTrue(replay["duplicate"])
        current = self.latest()
        plan = current["review_plan"]
        self.assertEqual(saved["data"]["plan_id"], plan["id"])
        self.assertEqual(plan["status"], "current")
        self.assertEqual(plan["reflection"]["previous_plan_id"], previous_plan["id"])
        self.assertTrue(plan["reflection"]["context_changed"])
        self.assertEqual(plan["reflection"]["conflict_changes"][0]["id"], conflict["id"])
        replacement, = plan["tasks"]
        self.assertEqual(replacement["kind"], "compare_evidence_conflict")
        self.assertCountEqual(replacement["evidence_references"], ["register", "report"])
        self.assertEqual(replacement["status"], "awaiting_review")
        self.assertEqual(current["objectives"], [objective])
        with self.assertRaises(HTTPException):
            await self.change("review_decided", 10, review_id=previous_task["id"], decision="approved")
        historical = await self.store.description_analysis("one", "owner", "planner", request)
        self.assertEqual(historical["source"]["text"], self.brief)
        status = await self.change("conversation_message", 10, text="What evidence is missing?")
        self.assertEqual(status["data"]["reply_text"], (
            "0 of 1 objectives verified. Compare the conflicting retained observations in Review decisions. "
            "The current review plan has decisions awaiting your review."
        ))
        self.assertEqual(self.latest()["review_plan"], plan)
        self.rows["one"].append({"collection": "evidence_conflicts", "entity_id": conflict["id"],
                                 "data": {**conflict, "revision": 2, "disposition": "explained"},
                                 "sequence": 2, "id": str(uuid.uuid4())})
        stale = await self.change("conversation_message", 11, text="Show progress")
        self.assertEqual(stale["data"]["reply_text"], (
            "0 of 1 objectives verified. Prepare a current review plan from the saved inputs."
        ))

    async def test_conversation_progress_reports_blockers_and_replays_the_saved_reply(self):
        intake = {"state": "evidence_only", "confirmed_revision": None, "defaults": {
            "model_id": "vendor/model", "profile": "audit", "budget_microusd": 0,
        }}
        with patch("memory.mission_context.prepare", AsyncMock(return_value=intake)):
            await self.store.record_creation(self.db, "one", "owner", uuid.uuid4(), self.brief)
        await self.db.commit()
        await self.change("conversation_review_started", 1)
        self.rows["one"].append({"collection": "evidence", "entity_id": "report", "data": {"id": "report"},
                                 "sequence": 1, "id": str(uuid.uuid4())})
        objective_id = self.latest()["objectives"][0]["id"]
        await self.change("objective_revised", 2, objective={
            "id": objective_id, "title": self.brief,
            "criteria": [{"id": "cite", "statement": "Review the retained report", "evidence_references": ["report"]}],
        })
        await self.change("review_plan_prepared", 3)
        task, = self.latest()["review_plan"]["tasks"]
        await self.change("review_decided", 4, review_id=task["id"], decision="approved")

        async def progress(expected: str, *, request: uuid.UUID | None = None) -> dict:
            before = self.latest()
            event = await self.change("conversation_message", before["revision"], request=request, text="Show progress")
            self.assertEqual(event["data"]["reply"], "review_status")
            self.assertEqual(event["data"]["reply_text"], f"0 of 1 objectives verified. {expected}")
            self.assertEqual(self.latest(), {**before, "revision": before["revision"] + 1})
            return event

        await progress("Check the cited evidence against the unverified objective criteria.")
        await self.change("objective_check_requested", 6, objective_id=objective_id)
        await progress("An evidence check is queued.")
        analysis_request = uuid.uuid4()
        await self.claim(analysis_request, revision=8)
        await progress("An evidence check is queued. Model analysis is pending.")

        conflict = {"id": "report-discrepancy", "revision": 1, "disposition": "pending",
                    "evidence_references": ["report", "register"]}
        self.rows["one"].append({"collection": "evidence_conflicts", "entity_id": conflict["id"], "data": conflict,
                                 "sequence": 1, "id": str(uuid.uuid4())})
        await progress("Prepare a current review plan from the saved inputs. "
                       "An evidence check is queued. Model analysis is pending.")
        with patch("memory.mission_cognition.settings.MISSION_REVIEW_QUEUE_ENABLED", True):
            await self.store.note_evidence_conflict_locked(self.db, "one", "owner", conflict)
        await self.db.commit()
        await self.store.fail_analysis("one", "owner", analysis_request, "timeout", unknown=True)

        request = uuid.uuid4()
        revision = self.latest()["revision"]
        original = await progress("A replacement review plan is queued. An evidence check is queued. "
                                  "Model usage is unknown and needs reconciliation.", request=request)
        with self.assertRaises(HTTPException) as forbidden:
            await self.change("conversation_message", revision, owner="other", request=request, text="Show progress")
        self.assertEqual(forbidden.exception.status_code, 404)

        with patch("llm.engagement_budget.reconciled_analysis_attempt", AsyncMock(return_value=None)):
            await self.change("analysis_reconciled", self.latest()["revision"], analysis_request_id=analysis_request)
        await progress("A replacement review plan is queued. An evidence check is queued.")
        row_count = len(self.rows["one"])
        replay = await self.change("conversation_message", revision, request=request, text="Show progress")
        self.assertEqual(replay, {**original, "duplicate": True})
        self.assertEqual(len(self.rows["one"]), row_count)

    async def test_local_review_plan_preserves_prerequisites_and_needs_no_model(self):
        with self.assertRaises(HTTPException):
            await self.change("review_plan_prepared", 0)
        await self.change("context_updated", 0, context={"description": self.brief, "language": "fr"})
        root = {"id": "root", "title": "Vérifier les documents", "criteria": [{"id": "first", "statement": "Check report dates"}]}
        await self.change("objective_revised", 1, objective=root)
        await self.change("objective_revised", 2, objective={
            "id": "dependent", "title": "Résumer les lacunes", "dependencies": ["root"],
            "criteria": [{"id": "second", "statement": "Summarize gaps in records"}],
        })
        prepare_id = uuid.uuid4()
        prepared = await self.change("review_plan_prepared", 3, request=prepare_id)
        plan = prepared["data"]["review_plan"]
        self.assertIsNone(self.latest()["configuration"])
        self.assertEqual(self.latest()["status"], "draft")
        self.assertEqual(plan["status"], "current")
        self.assertNotIn("fingerprint", plan)
        prerequisite, dependent = plan["tasks"]
        self.assertEqual(prerequisite["kind"], "clarify_record")
        self.assertEqual(prerequisite["criterion_ids"], ["first"])
        self.assertEqual(dependent["dependencies"], [prerequisite["id"]])
        self.assertEqual(dependent["status"], "awaiting_review")
        self.assertTrue((await self.change("review_plan_prepared", 3, request=prepare_id))["duplicate"])
        with self.assertRaises(HTTPException):
            await self.change("review_plan_prepared", 4)
        with self.assertRaises(HTTPException):
            await self.change("review_decided", 4, review_id=dependent["id"], decision="approved")
        await self.change("review_decided", 4, review_id=prerequisite["id"], decision="approved")
        await self.change("review_decided", 5, review_id=dependent["id"], decision="approved")
        projection = _review_projection(self.latest()["review_plan"], self.latest()["objectives"])
        self.assertEqual([item["completion_status"] for item in projection["tasks"]], ["unconfirmed", "blocked"])
        await self.change("objective_revised", 6, objective={**root, "title": "Inspect revised records"})
        self.assertEqual(self.latest()["review_plan"]["status"], "superseded")
        with self.assertRaises(HTTPException):
            await self.change("review_decided", 7, review_id=prerequisite["id"], decision="rejected")
        revised = await self.change("review_plan_prepared", 7)
        self.assertNotEqual(revised["data"]["review_plan"]["id"], plan["id"])
        self.assertEqual(revised["data"]["review_plan"]["reflection"]["revised_objectives"], ["root"])
        self.assertTrue(all(item["status"] == "awaiting_review" for item in revised["data"]["review_plan"]["tasks"]))

    async def test_local_plan_reopens_when_retained_catalog_entry_changes(self):
        await self.change("context_updated", 0, context={"description": self.brief, "language": "fr"})
        entry = {"id": "ref", "summary": "original saved observation"}
        self.rows["one"].append({"collection": "evidence", "entity_id": "ref", "data": entry,
                                 "sequence": 1, "id": str(uuid.uuid4())})
        await self.change("objective_revised", 1, objective={
            "id": "goal", "title": "Compare saved observations", "criteria": [
                {"id": "cite", "statement": "Read the catalog entry", "evidence_references": ["ref"]},
            ],
        })
        event = await self.change("review_plan_prepared", 2)
        task = event["data"]["review_plan"]["tasks"][0]
        self.assertEqual(task["evidence_references"], ["ref"])
        self.assertEqual(task["kind"], "review_retained_evidence")
        self.rows["one"][1]["data"] = {**entry, "summary": "changed catalog entry"}
        with self.assertRaises(HTTPException) as stale:
            await self.change("review_decided", 3, review_id=task["id"], decision="approved")
        self.assertEqual(stale.exception.status_code, 409)
        current = self.latest()
        projected = await self.store._current_review_plan(self.db, "one", "owner", current, current["objectives"])
        self.assertEqual(projected["status"], "superseded")
        reopened = await self.change("review_plan_prepared", 3)
        self.assertNotEqual(reopened["data"]["review_plan"]["tasks"][0]["id"], task["id"])

    async def test_previous_plan_detects_cited_conflict_without_notification(self):
        await self.change("context_updated", 0, context={"description": self.brief, "language": "fr"})
        self.rows["one"].append({"collection": "evidence", "entity_id": "first", "data": {"id": "first"},
                                 "sequence": 1, "id": str(uuid.uuid4())})
        await self.change("objective_revised", 1, objective={
            "id": "goal", "title": "Compare observations", "criteria": [
                {"id": "cite", "statement": "Read the saved observation", "evidence_references": ["first"]},
            ],
        })
        prepared = await self.change("review_plan_prepared", 2)
        task = prepared["data"]["review_plan"]["tasks"][0]
        conflict = {"id": "conflict-a", "revision": 1, "disposition": "pending", "evidence_references": ["second", "third"]}
        self.rows["one"].append({"collection": "evidence_conflicts", "entity_id": conflict["id"], "data": conflict,
                                 "sequence": 2, "id": str(uuid.uuid4())})
        prior = self.rows["one"][-2]["data"]["snapshot"]
        await self.store.note_evidence_conflict_locked(self.db, "one", "owner", conflict)
        self.assertEqual(self.pending, [])
        shown = await self.store._current_review_plan(self.db, "one", "owner", prior, prior["objectives"])
        self.assertEqual(shown["status"], "current")
        matching = {**conflict, "id": "conflict-b", "evidence_references": ["first", "third"]}
        self.rows["one"].append({"collection": "evidence_conflicts", "entity_id": matching["id"], "data": matching,
                                 "sequence": 3, "id": str(uuid.uuid4())})
        shown = await self.store._current_review_plan(self.db, "one", "owner", prior, prior["objectives"])
        self.assertEqual(shown["status"], "superseded")
        with self.assertRaises(HTTPException) as stale:
            await self.change("review_decided", 3, review_id=task["id"], decision="approved")
        self.assertEqual(stale.exception.status_code, 409)

    def retain_har_fixture(self):
        summary = {"fixture": "benign synthetic response"}
        canonical_content = har_metadata_content("capture", summary)
        metadata = {"source": HAR_SOURCE, "summary": summary, "sealed_inspection": evidence_cipher().encrypt(canonical({
            "session_id": "one", "capture_id": "capture", "summary": summary,
            "inspection": {"request": {}, "response": {}},
        })).decode()}
        source = SimpleNamespace(id="capture", data=metadata, content=canonical_content)
        self.db.scalars = AsyncMock(return_value=SimpleNamespace(all=lambda: [source]))
        self.rows["one"].append({"collection": "evidence", "entity_id": "e1", "data": {
            "id": "e1", "source_id": "capture", "provenance": HAR_SOURCE,
            "hashes": {"content_sha256": hashlib.sha256(canonical_content.encode()).hexdigest()},
        }, "sequence": 3, "id": str(uuid.uuid4())})
        return source

    async def test_plan_uses_only_current_hypotheses_linked_to_its_evidence(self):
        await self.initialize_mission()
        self.retain_har_fixture()
        evidence = self.rows["one"][-1]["data"]
        await self.change("objective_revised", 2, objective={"id": "audit", "title": "Interpret the archive", "criteria": [
            {"id": "review", "statement": "Explain the saved report.", "evidence_references": ["e1"]},
        ]})

        def save(identity, *, sid="one", **updates):
            item = {"id": identity, "title": "The saved report may be stale", "state": "OBSERVED", "revision": 1,
                    "scope_digest": digest({"review_only": True}), "model_digest": digest({}),
                    "supporting_evidence": ["e1"], "evidence_snapshot": {"e1": digest(evidence)}, **updates}
            self.rows.setdefault(sid, []).append({"collection": "research_hypotheses", "entity_id": identity,
                                                 "id": str(uuid.uuid4()), "data": item})

        save("linked")
        save("other-scope", scope_digest=digest({}))
        save("old-catalog", evidence_snapshot={"e1": digest({})})
        save("closed")
        save("closed", state="REJECTED", revision=2)
        save("other-mission", sid="two")
        plan = (await self.change("review_plan_prepared", 3))["data"]["review_plan"]
        self.assertEqual(list(plan["reasoning_context"]["items"]), ["hypothesis:linked"])
        task, = plan["tasks"]
        self.assertEqual(task["reasoning_references"], ["hypothesis:linked"])
        self.assertEqual(task["completion_status"], "unconfirmed")
        save("linked", state="REJECTED", revision=2)
        with self.assertRaises(HTTPException) as stale:
            await self.change("review_decided", 4, review_id=task["id"], decision="approved")
        self.assertEqual(stale.exception.status_code, 409)
        rebuilt = (await self.change("review_plan_prepared", 4))["data"]["review_plan"]
        self.assertFalse(rebuilt["reasoning_context"]["items"])
        self.assertFalse(rebuilt["tasks"][0]["reasoning_references"])
        for index in range(9):
            save(f"candidate-{index}")
        limited = (await self.change("review_plan_prepared", 5))["data"]["review_plan"]
        self.assertTrue(limited["reasoning_context"]["truncated"])
        self.assertEqual(len(limited["reasoning_context"]["items"]), 8)
        self.assertEqual(len(limited["tasks"][0]["reasoning_references"]), 8)

    async def test_integrity_criterion_requires_actual_retained_source_and_detects_changes(self):
        await self.initialize_mission()
        source = self.retain_har_fixture()
        canonical_content, metadata = source.content, source.data
        await self.change("objective_revised", 2, objective={"id": "main", "title": "Check archive integrity", "criteria": [
            {"id": "integrity", "statement": "Verify the captured response remains intact",
             "check": "retained_har_integrity", "evidence_references": ["e1"]},
            {"id": "review", "statement": "Review interpretation", "evidence_references": ["e1"]},
        ]})
        initial = await self.change("objective_checked", 3, objective_id="main")
        objective = initial["data"]["objective"]
        self.assertEqual(objective["status"], "partially_verified")
        self.assertEqual([item["status"] for item in objective["assessment"]], ["verified", "unconfirmed"])
        self.assertEqual(objective["assessment"][0]["evidence_references"], ["e1"])
        prepared = await self.change("review_plan_prepared", 4)
        task_id = prepared["data"]["review_plan"]["tasks"][0]["id"]
        await self.change("review_decided", 5, review_id=task_id, decision="approved")
        projected = _review_projection(self.latest()["review_plan"], self.latest()["objectives"])
        self.assertEqual(projected["tasks"][0]["completion_status"], "partially_verified")
        source.content += " tampered"
        self.review_only = False
        self.db.scalars.reset_mock()
        with patch("memory.mission_cognition.settings.MISSION_REVIEW_QUEUE_ENABLED", True):
            changed = await self.change("objective_checked", 6, objective_id="main")
        self.db.scalars.assert_awaited_once()
        self.assertEqual(changed["data"]["objective"]["status"], "contradicted")
        self.assertEqual(changed["data"]["invalidated_plan"]["cause"], "evidence_integrity")
        self.assertNotIn("rebuild", changed["data"])
        self.assertEqual(self.latest()["review_plan"]["status"], "superseded")
        revised = await self.change("review_plan_prepared", 7)
        plan = revised["data"]["review_plan"]
        self.assertEqual(plan["reflection"]["source_changes"], [
            {"evidence_reference": "e1", "previous_status": "verified", "current_status": "contradicted"},
        ])
        self.assertEqual(plan["tasks"][0]["kind"], "resolve_evidence_integrity")
        self.assertNotEqual(plan["tasks"][0]["id"], task_id)
        with self.assertRaises(HTTPException):
            await self.change("review_decided", 8, review_id=task_id, decision="approved")
        source.content = canonical_content
        source.data = {**metadata, "sealed_inspection": "unreadable-seal"}
        unreadable = await self.change("objective_checked", 8, objective_id="main")
        self.assertEqual(unreadable["data"]["objective"]["status"], "blocked")
        self.db.scalars.return_value = SimpleNamespace(all=list)
        missing = await self.change("objective_checked", 9, objective_id="main")
        self.assertEqual(missing["data"]["objective"]["status"], "blocked")
        saved = next(row for row in self.rows["one"] if row["id"] == initial["id"])
        self.assertEqual(saved["data"]["change"]["objective"]["status"], "partially_verified")

    async def test_completion_uses_current_evidence_and_preserves_history_on_reopen(self):
        await self.change("context_updated", 0, context={"description": self.brief, "language": "fr"})
        source = self.retain_har_fixture()
        await self.change("objective_revised", 1, objective={"id": "archive", "title": "Verify archive integrity", "criteria": [
            {"id": "seal", "statement": "The archived binding and digest verify",
             "check": "retained_har_integrity", "evidence_references": ["e1"]},
        ]})
        prepared = await self.change("review_plan_prepared", 2)
        review = prepared["data"]["review_plan"]["tasks"][0]["id"]
        await self.change("review_decided", 3, review_id=review, decision="approved")
        with self.assertRaises(HTTPException):
            await self.change("mission_completed", 4)
        await self.change("objective_checked", 4, objective_id="archive")
        self.review_only = False
        with self.assertRaises(HTTPException):
            await self.change("mission_completed", 5)
        self.review_only = True
        operation = uuid.uuid4()
        complete = await self.change("mission_completed", 5, request=operation)
        self.assertEqual(complete["data"]["completion"]["evidence_references"], ["e1"])
        self.assertEqual(self.latest()["status"], "completed")
        with self.assertRaises(HTTPException):
            await self.change("discussion_added", 6, text="This must not change a closed review")
        with self.assertRaises(HTTPException):
            await self.change("mission_reopened", 6)
        source.content += " tampered"
        reopened = await self.change("mission_reopened", 6)
        self.assertEqual(reopened["data"]["completion_revision"], complete["revision"])
        self.assertEqual(self.latest()["status"], "draft")
        self.assertEqual(self.latest()["objectives"][0]["status"], "contradicted")
        self.assertEqual(self.latest()["review_plan"]["status"], "superseded")
        self.assertEqual(self.latest()["review_plan"]["tasks"][0]["status"], "approved")
        self.assertTrue((await self.change("mission_completed", 5, request=operation))["duplicate"])
        with self.assertRaises(HTTPException):
            await self.change("mission_completed", 7)

    async def test_cited_conflict_reopens_completed_mission_in_evidence_transaction(self):
        await self.initialize_mission()
        self.retain_har_fixture()
        await self.change("objective_revised", 2, objective={"id": "archive", "title": "Verify archive integrity", "criteria": [
            {"id": "seal", "statement": "The archived binding and digest verify",
             "check": "retained_har_integrity", "evidence_references": ["e1"]},
        ]})
        await self.change("objective_checked", 3, objective_id="archive")
        prepared = await self.change("review_plan_prepared", 4)
        await self.change("review_decided", 5, review_id=prepared["data"]["review_plan"]["tasks"][0]["id"],
                          decision="approved")
        request = uuid.uuid4()
        await self.claim(request, revision=6)
        with self.assertRaises(HTTPException):
            await self.change("mission_completed", 7)
        await self.store.fail_analysis("one", "owner", request, "provider_admission_absent")
        await self.change("mission_completed", 8)
        conflict = {"id": "conflict-a", "revision": 1, "disposition": "pending", "evidence_references": ["e1", "other"]}
        await self.store.note_evidence_conflict_locked(self.db, "one", "owner", conflict)
        self.assertEqual(self.latest()["status"], "completed")
        self.assertEqual(self.pending[0].metadata_["data"]["type"], "mission_reopened")
        await self.db.commit()
        self.assertEqual(self.latest()["status"], "active")
        self.assertEqual(self.latest()["completion"]["reopen_cause"], "evidence_conflict")

    async def test_reconciliation_cannot_clear_uncertain_attempt(self):
        await self.initialize_mission()
        request = uuid.uuid4()
        await self.claim(request)
        await self.store.fail_analysis("one", "owner", request, "timeout", unknown=True)
        reconcile = self.enterContext(patch("llm.engagement_budget.reconciled_analysis_attempt", AsyncMock(
            side_effect=HTTPException(409, "Still uncertain"))))
        with self.assertRaises(HTTPException):
            await self.change("analysis_reconciled", 4, analysis_request_id=request)
        self.assertEqual(self.latest()["analysis_request"]["status"], "unknown")
        reconcile.side_effect = None
        reconcile.return_value = {"state": "succeeded", "attempt_id": "prior-attempt"}
        event = await self.change("analysis_reconciled", 4, analysis_request_id=request)
        self.assertEqual(event["origin"], "operator")
        self.assertEqual(event["correlation_id"], str(request))
        self.assertEqual(self.latest()["analysis_request"]["status"], "superseded")
        self.assertEqual(self.latest()["analyses"], {})
        self.assertEqual((await self.claim(uuid.uuid4(), revision=5))["data"]["status"], "pending")

    def test_bounded_evidence_graph_never_reports_current_verification_from_a_saved_state(self):
        graph = MissionCognition._evidence_graph(
            [{"id": "evidence", "summary": "Saved observation", "provenance": "worker_receipt",
              "trust": "untrusted_observation", "source_id": "receipt", "source_timestamp": "then",
              "hashes": {"content_sha256": "digest"}}],
            [],
            [{"id": "finding", "title": "Finding", "state": "reportable", "revision": 3,
              "evidence_references": ["evidence"]}],
            2,
        )
        self.assertEqual(graph["nodes"][1]["state"], "recorded_reportable")
        self.assertEqual(graph["edges"], [{"source": "finding:finding", "target": "evidence", "relation": "cites"}])

    async def test_document_limit_does_not_block_exact_request_replay(self):
        def document(revision: int) -> DocumentInput:
            return DocumentInput(request_id=uuid.uuid4(), expected_revision=revision, name="retained.txt",
                                 language="en", text=f"Retained source {revision}")

        first = document(0)
        with patch("memory.mission_cognition.retain_document") as retain:
            await self.store.attach_document("one", "owner", first)
            for revision in range(1, MAX_DOCUMENTS):
                await self.store.attach_document("one", "owner", document(revision))
            with self.assertRaises(HTTPException) as limited:
                await self.store.attach_document("one", "owner", document(MAX_DOCUMENTS))
            self.assertEqual(limited.exception.status_code, 409)
            self.assertTrue((await self.store.attach_document("one", "owner", first))["duplicate"])
            self.assertEqual(retain.call_count, MAX_DOCUMENTS)
        self.assertEqual(len(self.latest()["documents"]), MAX_DOCUMENTS)

    def test_reasoning_graph_distinguishes_statements_quotes_and_hypotheses(self):
        item = {"text": "The accounts may describe different periods", "evidence_references": ["retained-a"]}
        snapshot = {
            "session_id": "one", "objectives": [],
            "context": {"description": "Compare known records", "revision": 2,
                        "known_facts": ["An operator supplied a report"], "unknowns": ["Which period?"]},
            "analyses": {"reviewer": {"summary": "Extracted from the brief", "revision": 4,
                                      "model_id": "vendor/model", "hypotheses": [item, item],
                                      "extraction": {"stated_facts": ["An operator supplied a report"],
                                                     "uncertainties": ["Which period?"]}}},
        }
        graph = MissionCognition._reasoning_graph(snapshot, [], [], 20)
        by_kind = {node["kind"]: node for node in graph["nodes"] if node["kind"] != "question"}
        statement = by_kind["stated_fact"]
        quote = by_kind["quoted_statement"]
        hypothesis = by_kind["hypothesis"]
        self.assertEqual((statement["provenance"], statement["state"]), ("operator_statement", "unconfirmed"))
        self.assertEqual((quote["provenance"], quote["state"]), ("model_excerpt", "unconfirmed"))
        self.assertEqual((hypothesis["provenance"], hypothesis["state"], hypothesis["evidence_references"]),
                         ("model_hypothesis", "unconfirmed", ["retained-a"]))
        self.assertEqual(sum(node["kind"] == "hypothesis" for node in graph["nodes"]), 1)
        self.assertIn({"source": hypothesis["id"], "target": "role_analysis:reviewer", "relation": "proposed_in"},
                      graph["edges"])
        self.assertEqual({node["state"] for node in graph["nodes"] if node["kind"] == "question"}, {"unresolved"})
        smaller = MissionCognition._reasoning_graph(snapshot, [], [], 2)
        self.assertTrue(smaller["truncated"])
        self.assertEqual(smaller["edges"], [])
