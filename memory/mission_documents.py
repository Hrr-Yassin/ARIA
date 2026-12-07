"""Encrypted text sources kept outside prompts and the public mission ledger."""
from __future__ import annotations

import json
import re
import unicodedata
import uuid
from hashlib import sha256
from typing import Annotated, Literal

from cryptography.fernet import InvalidToken
from fastapi import HTTPException
from pydantic import Field, StringConstraints, model_validator
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from memory.database_models import DecisionLog
from memory.team_tasks import Strict, public
from memory.traffic_observations import canonical
from security.encryption import evidence_cipher

MAX_DOCUMENT_BYTES = 32 * 1024
MAX_DOCUMENTS = 10
MAX_PREVIEW_CHARS = 6000
MAX_PASSAGE_CHARS = 480
MAX_PASSAGE_REFERENCES = 12
MAX_PASSAGE_RESULTS = 8
DOCUMENT_RECORD = 'mission_document'
_WORD = re.compile(r'[^\W_]+')


class DocumentInput(Strict):
    request_id: uuid.UUID
    expected_revision: Annotated[int, Field(strict=True, ge=0)]
    name: Annotated[str, StringConstraints(strip_whitespace=True, min_length=1, max_length=100)]
    language: Literal['en', 'fr']
    text: Annotated[str, Field(min_length=1, max_length=MAX_DOCUMENT_BYTES)]

    @model_validator(mode='after')
    def bounded_text(self) -> DocumentInput:
        if (not self.name.lower().endswith(('.txt', '.md')) or '/' in self.name or '\\' in self.name
                or any(ord(char) < 32 or ord(char) == 127 for char in self.name)):
            raise ValueError('Use a plain .txt or .md filename')
        if (not self.text.strip() or len(self.text.encode('utf-8')) > MAX_DOCUMENT_BYTES
                or any(ord(char) < 32 and char not in '\t\r\n' for char in self.text)):
            raise ValueError('The document must contain bounded UTF-8 text')
        return self


class PassageReference(Strict):
    document_id: uuid.UUID
    line: Annotated[int, Field(strict=True, ge=1, le=MAX_DOCUMENT_BYTES)]
    column: Annotated[int, Field(strict=True, ge=1, le=MAX_DOCUMENT_BYTES * 4)]
    sha256: Annotated[str, Field(pattern=r'^[a-f0-9]{64}$')]


def document_details(sid: str, body: DocumentInput) -> dict:
    content = body.text.encode('utf-8')
    return {'id': str(uuid.uuid5(uuid.NAMESPACE_URL, f'aria-mission-document:{sid}:{body.request_id}')),
            'name': public(body.name), 'language': body.language, 'sha256': sha256(content).hexdigest(),
            'size_bytes': len(content), 'provenance': 'operator_document', 'state': 'unconfirmed'}


def retain_document(db: AsyncSession, sid: str, owner: str, details: dict, text: str) -> None:
    payload = {'mission_id': sid, 'document': details, 'text': text}
    sealed = evidence_cipher().encrypt(canonical(payload)).decode('ascii')
    db.add(DecisionLog(id=details['id'], session_id=sid, user_id=owner, decision_type=DOCUMENT_RECORD,
                       metadata_={'sealed_document': sealed}))


def _document_text(sealed: object, sid: str, details: dict) -> str:
    if not isinstance(sealed, str):
        raise HTTPException(409, 'The saved document is unavailable')
    try:
        payload = json.loads(evidence_cipher().decrypt(sealed.encode('ascii')))
        text = payload['text']
        raw = text.encode('utf-8')
        if (payload['mission_id'] != sid or payload['document'] != details
                or len(raw) != details['size_bytes'] or sha256(raw).hexdigest() != details['sha256']):
            raise ValueError('Document binding mismatch')
    except (InvalidToken, AttributeError, KeyError, TypeError, ValueError, RecursionError):
        raise HTTPException(409, 'The saved document failed its integrity check') from None
    return text


async def redacted_document(db: AsyncSession, sid: str, owner: str, details: dict) -> str:
    record = await db.scalar(select(DecisionLog.metadata_).where(
        DecisionLog.id == details['id'], DecisionLog.session_id == sid,
        DecisionLog.user_id == owner, DecisionLog.decision_type == DOCUMENT_RECORD,
    ))
    return public(_document_text((record or {}).get('sealed_document'), sid, details))


def _terms(value: str) -> set[str]:
    decomposed = unicodedata.normalize('NFKD', value.casefold())
    return set(_WORD.findall(''.join(char for char in decomposed if not unicodedata.combining(char))))


def search_passages(text: str, document_id: str, query: str) -> dict:
    terms = _terms(query)
    if not 1 <= len(terms) <= 12:
        raise HTTPException(422, 'Search with one to twelve words')
    matches = []
    for line, content in enumerate(text.splitlines(), 1):
        for start in range(0, len(content), MAX_PASSAGE_CHARS):
            passage = content[start:start + MAX_PASSAGE_CHARS]
            if terms <= _terms(passage):
                if len(matches) == MAX_PASSAGE_RESULTS:
                    return {'document_id': document_id, 'passages': matches, 'truncated': True}
                matches.append({'document_id': document_id, 'line': line, 'column': start + 1,
                                'sha256': sha256(passage.encode('utf-8')).hexdigest(), 'text': passage})
    return {'document_id': document_id, 'passages': matches, 'truncated': False}


def resolve_passage(text: str, reference: dict, *, include_context: bool = False) -> dict:
    lines = text.splitlines()
    start = reference['column'] - 1
    if reference['line'] > len(lines) or start % MAX_PASSAGE_CHARS:
        raise HTTPException(409, 'The saved passage no longer matches the redacted document')
    index = reference['line'] - 1
    line = lines[index]
    passage = line[start:start + MAX_PASSAGE_CHARS]
    if not passage or sha256(passage.encode('utf-8')).hexdigest() != reference['sha256']:
        raise HTTPException(409, 'The saved passage no longer matches the redacted document')
    result = {**reference, 'text': passage}
    if include_context:
        neighbor_limit = 320
        end = start + len(passage)
        previous = lines[index - 1][-neighbor_limit:] + '\n' if index else ''
        following = '\n' + lines[index + 1][:neighbor_limit] if index + 1 < len(lines) else ''
        result['before'] = (previous + line[max(0, start - neighbor_limit):start])[-neighbor_limit:]
        result['after'] = (line[end:end + neighbor_limit] + following)[:neighbor_limit]
    return result


async def document_preview(db: AsyncSession, sid: str, owner: str, details: dict) -> dict:
    text = await redacted_document(db, sid, owner, details)
    return {'document': details, 'preview': text[:MAX_PREVIEW_CHARS], 'truncated': len(text) > MAX_PREVIEW_CHARS}
