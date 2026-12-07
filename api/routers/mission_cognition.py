"""Owner-only endpoints for reasoning over retained mission information."""
from __future__ import annotations

import json
from hashlib import sha256
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.routing import APIRoute
from pydantic import Field, StringConstraints
from starlette.responses import JSONResponse, Response

from api.auth import TokenData, get_current_user
from api.routers.mission import RecordID, require_owner
from config.settings import settings
from llm.mission_understanding import MAX_EXCERPT, extraction_spans, understand_mission
from llm.planner_errors import failure_origin
from llm.provider_tariffs import fetch_model_catalog, valid_mission_model
from memory.access_scope import DEFENSIVE_ASSISTANCE
from memory.database_models import async_session
from memory.mission_cognition import (Configure, LongText, MissionMutation, PassageAnalysis, QueueObjectiveCheck,
                                     Role, mission_cognition)
from memory.mission_context import REVIEW_SCOPE
from memory.mission_documents import MAX_DOCUMENT_BYTES, DocumentInput, PassageReference
from memory.session_manager import session_manager
from memory.team_tasks import Strict


class MissionRoute(APIRoute):
    def get_route_handler(self):
        endpoint = super().get_route_handler()

        async def handle(request: Request) -> Response:
            try:
                response = await endpoint(request)
            except RequestValidationError:
                # The submitted context can contain private notes or pasted material.
                response = JSONResponse({'detail': 'Invalid mission request'}, status_code=422)
            response.headers['Cache-Control'] = 'no-store'
            return response

        return handle


router = APIRouter(route_class=MissionRoute)


class SessionInput(Strict):
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    request_id: UUID = Field(default_factory=uuid4)


class ConversationInput(Strict):
    message: LongText
    request_id: UUID


class AnalysisRequest(Strict):
    request_id: UUID
    expected_revision: Annotated[int, Field(strict=True, ge=0)]
    role: Role
    share_description: Annotated[bool, Field(strict=True)] = False
    share_passage: Annotated[bool, Field(strict=True)] = False
    passage: PassageReference | None = None


class PassageSearch(Strict):
    query: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=160)]


@router.post('/cognition/sessions', status_code=201)
async def create_session(body: SessionInput, user: TokenData = Depends(get_current_user)) -> dict:
    return await session_manager.create_session(
        user.user_id, '', body.name, DEFENSIVE_ASSISTANCE, REVIEW_SCOPE,
        creation_request_id=body.request_id,
    )


@router.post('/cognition/conversations', status_code=201)
async def open_conversation(body: ConversationInput, user: TokenData = Depends(get_current_user)) -> dict:
    return await session_manager.create_session(user.user_id, '', creation_request_id=body.request_id,
                                                opening_message=body.message)


@router.get('/{sid}/cognition')
async def view(sid: RecordID, user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    snapshot = await mission_cognition.view(sid, user.user_id)
    return {**snapshot, 'objective_check_queue_enabled': settings.MISSION_REVIEW_QUEUE_ENABLED and snapshot['review_only']}


@router.post('/{sid}/cognition')
async def change(sid: RecordID, body: MissionMutation, user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    if isinstance(body, Configure) and not valid_mission_model(body.configuration.model_id):
        raise HTTPException(422, 'Select a specific OpenRouter model')
    if isinstance(body, QueueObjectiveCheck) and not settings.MISSION_REVIEW_QUEUE_ENABLED:
        raise HTTPException(503, 'Background evidence checks are unavailable')
    return await mission_cognition.mutate(sid, user.user_id, body)


@router.get('/{sid}/cognition/events')
async def events(
    sid: RecordID, after: Annotated[int, Query(ge=0, le=2**63-1)] = 0,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    user: TokenData = Depends(get_current_user),
) -> dict:
    await require_owner(sid, user)
    return await mission_cognition.events(sid, user.user_id, after, limit)


@router.get('/{sid}/cognition/graph/{kind}')
async def graph(
    sid: RecordID, kind: Literal['asset', 'reasoning', 'evidence'],
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    user: TokenData = Depends(get_current_user),
) -> dict:
    await require_owner(sid, user)
    return await mission_cognition.graph(sid, user.user_id, kind, limit)


@router.get('/{sid}/cognition/models')
async def models(sid: RecordID, user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    try:
        async with async_session() as db:
            catalog = await fetch_model_catalog(db, user.user_id)
    except HTTPException as error:
        return {'state': 'unavailable', 'models': [], 'detail': error.detail}
    return {'state': 'available', 'models': catalog}


async def _document_json(request: Request, limit: int) -> object:
    if request.headers.get('content-type', '').partition(';')[0].strip().lower() != 'application/json':
        raise HTTPException(415, 'Expected a UTF-8 document submission')
    raw = bytearray()
    async for chunk in request.stream():
        if len(raw) + len(chunk) > limit:
            raise HTTPException(413, 'The document request is too large')
        raw.extend(chunk)
    return json.loads(raw.decode('utf-8'))


@router.post('/{sid}/cognition/documents', status_code=201)
async def attach_document(sid: RecordID, request: Request, user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    try:
        # Include worst-case JSON escaping of the text before decoding.
        body = DocumentInput.model_validate(await _document_json(request, MAX_DOCUMENT_BYTES * 6 + 2048))
    except (ValueError, RecursionError):
        raise HTTPException(422, 'Submit a non-empty UTF-8 .txt or .md document up to 32 KiB') from None
    return await mission_cognition.attach_document(sid, user.user_id, body)


@router.get('/{sid}/cognition/documents/{document_id}')
async def preview_document(sid: RecordID, document_id: UUID, user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    return await mission_cognition.preview_document(sid, user.user_id, document_id)


@router.post('/{sid}/cognition/documents/{document_id}/passages')
async def document_passages(sid: RecordID, document_id: UUID, request: Request,
                            user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    try:
        search = PassageSearch.model_validate(await _document_json(request, 2048))
    except (ValueError, RecursionError):
        raise HTTPException(422, 'Enter a search of up to 160 characters') from None
    return await mission_cognition.preview_document(sid, user.user_id, document_id, query=search.query)


@router.get('/{sid}/cognition/documents/{document_id}/passages/{line}/{column}')
async def cited_passage(sid: RecordID, document_id: UUID,
                        line: Annotated[int, Path(ge=1, le=MAX_DOCUMENT_BYTES)],
                        column: Annotated[int, Path(ge=1, le=MAX_DOCUMENT_BYTES * 4)],
                        quote_sha256: Annotated[str, Query(pattern=r'^[a-f0-9]{64}$')],
                        user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    reference = PassageReference(document_id=document_id, line=line, column=column, sha256=quote_sha256)
    return await mission_cognition.preview_document(sid, user.user_id, document_id, reference=reference)


@router.get('/{sid}/cognition/analysis/passages/{role}/{request_id}')
async def passage_analysis(sid: RecordID, role: Role, request_id: UUID,
                           user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    return await mission_cognition.passage_analysis(sid, user.user_id, role, request_id)


@router.get('/{sid}/cognition/analysis/description/{role}/{request_id}')
async def description_analysis(sid: RecordID, role: Role, request_id: UUID,
                                user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    return await mission_cognition.description_analysis(sid, user.user_id, role, request_id)


@router.post('/{sid}/cognition/analysis')
async def analyze(sid: RecordID, body: AnalysisRequest, user: TokenData = Depends(get_current_user)) -> dict:
    await require_owner(sid, user)
    owner = user.user_id
    if body.passage is not None:
        if not body.share_passage or body.share_description:
            raise HTTPException(422, 'Confirm sharing of this cited passage only')
        claim, excerpt = await mission_cognition.claim_passage_analysis(
            sid, owner, body.request_id, body.expected_revision, body.role, body.passage,
        )
    else:
        if not body.share_description or body.share_passage:
            raise HTTPException(422, 'Confirm sharing of the saved description with OpenRouter')
        snapshot = await mission_cognition.view(sid, owner)
        excerpt = (snapshot['context'] or {}).get('description', '')
        if not excerpt or len(excerpt) > MAX_EXCERPT:
            raise HTTPException(422, f'Save a mission description of up to {MAX_EXCERPT} characters first')
        claim = await mission_cognition.claim_analysis(
            sid, owner, body.request_id, body.expected_revision, body.role,
            excerpt_sha256=sha256(excerpt.encode()).hexdigest(),
        )
    if claim['duplicate']:
        return claim

    model = claim['data']['model_id']
    try:
        result = await understand_mission(sid, owner, model, excerpt,
                                          request_id=str(body.request_id), sharing_approved=True,
                                          role=body.role)
    except HTTPException as error:
        detail = error.detail if isinstance(error.detail, dict) else {}
        code = detail.get('code') or 'mission_analysis_rejected'
        origin = failure_origin(code)
        # Key exhaustion happens before a reservation or provider call.
        known_rejection = code in {'mission_excerpt_rejected', 'openrouter_required', 'rate_limited', 'all_exhausted'}
        await mission_cognition.fail_analysis(
            sid, owner, body.request_id, code,
            unknown=not known_rejection and origin in {'provider', 'application', None},
        )
        raise

    extraction = result['extraction']
    if body.passage is not None:
        spans = extraction_spans(extraction, excerpt)
        return await mission_cognition.record_passage_analysis(sid, owner, body.request_id, PassageAnalysis(
            role=body.role, model_id=model, spans=spans,
        ))
    return await mission_cognition.record_analysis(sid, owner, body.request_id, {
        'role': body.role, 'model_id': model,
        'summary': extraction['intent'] or 'The shared description did not state a clear intent.',
        'extraction': extraction,
    })
