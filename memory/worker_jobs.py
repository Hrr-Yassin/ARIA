"""Durable worker jobs. A transport cancellation is never a termination receipt."""
import asyncio
import hashlib
import json
import re
import shlex
import time
import uuid
from typing import Any

import httpx
import structlog
from fastapi import HTTPException
from sqlalchemy import func, select

from config.settings import settings
from memory.database_models import DecisionLog, PentestSession, async_session

TERMINAL = {'succeeded', 'failed', 'cancelled'}
MAX_ACTIVE_JOBS = 5          # concurrent unfinished worker jobs per engagement
STATES = TERMINAL | {'prepared', 'dispatching', 'queued', 'running', 'cancel_requested', 'unknown'}
log = structlog.get_logger(__name__)


def catalogable_receipt_hashes(record: dict) -> dict[str, str]:
    """Validate terminal status and digests before offering catalog admission."""
    state = record.get('state')
    if not isinstance(state, str) or state not in TERMINAL:
        raise ValueError('Terminal worker receipt not found')
    exit_code = record.get('exit_code')
    if state in {'succeeded', 'failed'} and (type(exit_code) is not int or
            (state == 'succeeded') != (exit_code == 0)):
        raise ValueError('Worker receipt state and exit status disagree')
    hashes = {key: record[key] for key in ('output_hash', 'stderr_hash') if record.get(key)}
    if not hashes or any(not isinstance(value, str) or not re.fullmatch(r'[a-f0-9]{64}', value)
                         for value in hashes.values()):
        raise ValueError('Worker receipt has no valid stored output hashes')
    return hashes


def bound_adapter_attestation(record: dict) -> dict[str, str] | None:
    """Project adapter metadata only when its durable receipt bindings match."""
    from pydantic import ValidationError
    from security_tools.models import AdapterAttestation

    if record.get('state') not in {'succeeded', 'failed'}:
        return None
    try:
        attestation = AdapterAttestation.model_validate(record.get('adapter_attestation'))
    except ValidationError:
        return None
    if (attestation.capability == record.get('adapter_capability')
            and attestation.request_sha256 == record.get('adapter_request_sha256')
            and attestation.registry_sha256 == record.get('adapter_registry_sha256')
            and re.fullmatch(r'[0-9]+(?:\.[0-9]+)+[a-zA-Z0-9.+_-]*', attestation.declared_tool_version)):
        return attestation.model_dump()
    return None


def attested_declared_version(record: dict) -> str | None:
    attestation = bound_adapter_attestation(record)
    return attestation['declared_tool_version'] if attestation else None


def saved_source_review(record: dict) -> dict | None:
    if record.get('adapter_capability') != 'semgrep.source.scan.v1' or not attested_declared_version(record):
        return None
    review = record.get('saved_source_review')
    digest = record.get('output_hash')
    if (not isinstance(review, dict) or not isinstance(digest, str) or not re.fullmatch(r'[a-f0-9]{64}', digest)
            or review.get('output_sha256') != digest):
        return None
    count = review.get('observation_count')
    status = review.get('parser_status')
    truncated = review.get('truncated')
    if (type(count) is not int or not 0 <= count <= 128 or type(truncated) is not bool
            or status not in ('none', 'invalid_output', 'tool_failed', 'timeout',
                              'resource_exhausted', 'cancelled', 'unknown')):
        return None
    if status == 'none':
        if record['state'] != 'succeeded' or truncated:
            return None
    elif count != 0:
        return None
    summary = {'parser_status': 'parsed' if status == 'none' else status,
               'unverified_observations': count, 'truncated': truncated}
    matches = review.get('dynamic_python_evaluation_matches')
    if status == 'none' and type(matches) is int and 0 <= matches <= count:
        summary['dynamic_python_evaluation_matches'] = matches
    return summary


# An orphaned job is settled only this long after its own deadline, when no live request can still drive it.
ORPHAN_GRACE_SECONDS = 60
RECONCILE_SECONDS = 15


class SQLJobStore:
    @staticmethod
    def key(job_id):
        return str(uuid.uuid5(uuid.NAMESPACE_URL, 'aria-worker:' + job_id))

    async def create(self, job):
        async with async_session() as db:
            session = (await db.execute(select(PentestSession).where(PentestSession.id == job['session_id']).with_for_update())).scalar_one_or_none()
            if not session or (session.metadata_ or {}).get('worker_blocked'):
                raise HTTPException(409, 'Engagement execution is fenced')
            active = (await db.execute(select(DecisionLog).where(DecisionLog.session_id == job['session_id'],
                DecisionLog.decision_type == 'worker_job', DecisionLog.metadata_['state'].as_string().not_in(TERMINAL)))).scalars().all()
            if len(active) >= MAX_ACTIVE_JOBS or any(r.metadata_['state'] in {'unknown', 'cancel_requested'} or r.metadata_.get('cancel_requested') for r in active):
                raise HTTPException(409, 'Engagement has active or unresolved worker jobs')
            policy = (session.scope or {}).get('program_policy')
            if policy:
                from orchestrator.program_scope import ExecutionRules
                if policy.get('state') != 'active' or session.scope != job.get('scope'):
                    raise HTTPException(409, 'Program policy changed before admission')
                rules = ExecutionRules.model_validate(policy['rules'])
                metadata = dict(session.metadata_ or {})
                used = int(metadata.get('program_requests_used', 0))
                now = time.time()
                if metadata.get('program_overloaded'):
                    raise HTTPException(429, 'Engagement stopped after overload; use a new engagement after review')
                if used >= rules.max_requests:
                    raise HTTPException(429, 'Engagement request budget exhausted')
                if len(active) >= rules.concurrency:
                    raise HTTPException(429, 'Engagement concurrency budget exhausted')
                if now < max(float(metadata.get('program_next_request_at', 0)),
                             float(metadata.get('program_backoff_until', 0))):
                    raise HTTPException(429, 'Engagement rate limit or overload backoff is active')
                metadata.update(program_requests_used=used + 1,
                                program_next_request_at=now + rules.min_interval_seconds)
                session.metadata_ = metadata
            db.add(DecisionLog(id=self.key(job['job_id']), session_id=job['session_id'],
                user_id=job['user_id'], decision_type='worker_job', metadata_=job))
            await db.commit()

    async def expire_http(self):
        from datetime import datetime, timezone
        async with async_session() as db:
            rows = (await db.execute(select(DecisionLog).where(
                DecisionLog.decision_type == 'worker_job',
                DecisionLog.metadata_['state'].as_string().in_(TERMINAL),
                DecisionLog.metadata_['private_expires_at'].as_string() <= datetime.now(timezone.utc).isoformat()
            ).with_for_update())).scalars().all()
            for row in rows:
                data = dict(row.metadata_)
                data.pop('protected_http', None)
                data.pop('protected_response', None)
                data['private_evidence_expired'] = True
                row.metadata_ = data
            await db.commit()

    async def fence(self, session_id, resume=False):
        async with async_session() as db:
            session = (await db.execute(select(PentestSession).where(PentestSession.id == session_id).with_for_update())).scalar_one_or_none()
            if not session:
                raise HTTPException(403, 'Engagement access denied')
            metadata = dict(session.metadata_ or {})
            if resume:
                active = (await db.execute(select(DecisionLog).where(DecisionLog.session_id == session_id,
                    DecisionLog.decision_type == 'worker_job', DecisionLog.metadata_['state'].as_string().not_in(TERMINAL)))).scalars().all()
                if active and metadata.get('worker_blocked'):
                    raise HTTPException(409, 'Worker cancellation is unresolved')
                metadata['worker_blocked'] = False
            else:
                metadata['worker_blocked'] = True
                metadata['worker_epoch'] = int(metadata.get('worker_epoch', 0)) + 1
            session.metadata_ = metadata
            await db.commit()

    async def get(self, job_id):
        async with async_session() as db:
            row = (await db.execute(select(DecisionLog).where(
                DecisionLog.id == self.key(job_id), DecisionLog.decision_type == 'worker_job'))).scalar_one_or_none()
            return dict(row.metadata_) if row else None

    async def update(self, job_id, values, expected=None):
        async with async_session() as db:
            row = (await db.execute(select(DecisionLog).where(
                DecisionLog.id == self.key(job_id), DecisionLog.decision_type == 'worker_job').with_for_update())).scalar_one_or_none()
            if not row:
                raise ValueError('Unknown job')
            previous = dict(row.metadata_)
            if expected is not None and previous['state'] not in expected:
                return previous
            previous.update(values, revision=previous.get('revision', 0) + 1)
            row.metadata_ = previous
            if values.get('overloaded'):
                session = (await db.execute(select(PentestSession).where(
                    PentestSession.id == previous['session_id']).with_for_update())).scalar_one()
                metadata = dict(session.metadata_ or {})
                # Stop until explicit owner review; retry-after cannot shorten this stop.
                metadata['program_backoff_until'] = time.time() + 86400
                metadata['program_overloaded'] = True
                session.metadata_ = metadata
            await db.commit()
            return previous

    async def list(self, session_id=None):
        async with async_session() as db:
            query = select(DecisionLog).where(DecisionLog.decision_type == 'worker_job')
            if session_id is not None:
                query = query.where(DecisionLog.session_id == session_id)
            rows = (await db.execute(query)).scalars().all()
            return [dict(row.metadata_) for row in rows]

    async def unsettled(self):
        """Jobs of every engagement that have no terminal state."""
        async with async_session() as db:
            rows = (await db.execute(select(DecisionLog).where(
                DecisionLog.decision_type == 'worker_job',
                DecisionLog.metadata_['state'].as_string().not_in(TERMINAL)))).scalars().all()
            return [dict(row.metadata_) for row in rows]

    async def summary(self, session_id=None):
        """Fixed-cardinality receipt counts for operational monitoring."""
        state = DecisionLog.metadata_['state'].as_string()
        query = select(state, func.count()).where(
            DecisionLog.decision_type == 'worker_job')
        if session_id is not None:
            query = query.where(DecisionLog.session_id == session_id)
        query = query.group_by(state)
        async with async_session() as db:
            rows = (await db.execute(query)).all()
        counts = {name: 0 for name in sorted(STATES)}
        for name, count in rows:
            label = name if name in counts else 'unknown'
            counts[label] += int(count or 0)
        active = sum(counts[name] for name in (
            'prepared', 'dispatching', 'queued', 'running',
            'cancel_requested', 'unknown'))
        return {'schema': 'aria.worker.summary.v1', 'counts': counts,
                'active': active,
                'unresolved': counts['cancel_requested'] + counts['unknown']}


class WorkerClient:
    def __init__(self, transport=None):
        self.transport = transport

    async def request(self, method: str, path: str, payload: dict | None = None,
                      timeout: float = 10, *, job_id: str | None = None,
                      session_id: str | None = None) -> Any:
        if not settings.KALI_AGENT_URL:
            raise HTTPException(503, 'Worker is not configured')
        # Closed local diagnostics, independent of worker-supplied receipt fields.
        # HTTP exchange includes response reading/closure and worker-side work;
        # it cannot isolate network, container lifecycle or tool execution.
        operation = {('GET', '/capabilities'): 'capabilities', ('POST', '/jobs'): 'submit',
                     ('POST', '/execute'): 'legacy_execute'}.get((method, path.partition('?')[0]), 'other')
        parts = path.split('/')
        if len(parts) == 3 and parts[1] == 'jobs' and method == 'GET':
            operation = 'status'
        elif len(parts) == 4 and parts[1] == 'jobs' and method == 'POST':
            operation = {'cancel': 'cancel', 'retention': 'retention'}.get(parts[3], 'other')
        request_id = uuid.uuid4().hex
        started = time.monotonic_ns()
        exchange_ms = decode_ms = status = None
        outcome = 'failed'
        try:
            async with httpx.AsyncClient(transport=self.transport, timeout=timeout, follow_redirects=False) as client:
                exchange_started = time.monotonic_ns()
                try:
                    async with client.stream(method, settings.KALI_AGENT_URL.rstrip('/') + path,
                            headers={'Authorization': 'Bearer ' + settings.KALI_AGENT_TOKEN}, json=payload) as response:
                        status = response.status_code
                        response.raise_for_status()
                        content = bytearray()
                        async for chunk in response.aiter_bytes(chunk_size=65536):
                            if len(content) + len(chunk) > 1_000_000:
                                raise ValueError('Worker response exceeds limit')
                            content.extend(chunk)
                finally:
                    exchange_ms = (time.monotonic_ns() - exchange_started) / 1e6
                decode_started = time.monotonic_ns()
                try:
                    result = json.loads(content)
                finally:
                    decode_ms = (time.monotonic_ns() - decode_started) / 1e6
            outcome = 'response_decoded'
            return result
        except asyncio.CancelledError:
            outcome = 'cancelled'
            raise
        finally:
            log.info('worker_http_exchange', worker_request_id=request_id,
                operation=operation, job_id=job_id, session_id=session_id,
                status=status, outcome=outcome, timings={
                    'worker_http_exchange_ms': exchange_ms,
                    'worker_response_decode_ms': decode_ms,
                    'worker_client_total_ms': (time.monotonic_ns() - started) / 1e6})

    @staticmethod
    def snapshot(data, job):
        if (not isinstance(data, dict) or data.get('job_id') != job['job_id']
                or data.get('session_id') != job['session_id'] or data.get('state') not in STATES - {'prepared', 'dispatching', 'unknown'}):
            raise ValueError('Worker identity/state mismatch')
        state = data['state']
        if state == 'cancelled' and data.get('terminated') is not True:
            raise ValueError('Worker has not confirmed termination')
        if state in {'succeeded', 'failed'} and type(data.get('exit_code')) is not int:
            raise ValueError('Worker exit status is missing')
        if state in {'succeeded', 'failed'} and ((state == 'succeeded') != (data['exit_code'] == 0)):
            raise ValueError('Inconsistent worker exit status')
        return {**data, 'stdout': str(data.get('stdout', ''))[:100000], 'stderr': str(data.get('stderr', ''))[:10000]}

    async def capabilities(self, *, include_image_inventory: bool = False):
        path = '/capabilities?include_image_inventory=true' if include_image_inventory else '/capabilities'
        caps = await self.request('GET', path)
        if not isinstance(caps, dict) or caps.get('protocol') != 'aria-jobs-v1' or caps.get('idempotency') is not True or caps.get('cancellation') is not True or caps.get('network_scope') is not True:
            raise ValueError('Worker lacks required job capabilities')
        return caps

    async def submit(self, job, command, timeout):
        return self.snapshot(await self.request('POST', '/jobs', {'job_id': job['job_id'],
            'session_id': job['session_id'], 'command': command, 'timeout': timeout,
            'scope': job.get('scope', {}), **({'protected_http': job['protected_http']} if job.get('protected_http') else {})},
            timeout=timeout+5, job_id=job['job_id'], session_id=job['session_id']), job)

    async def status(self, job):
        return self.snapshot(await self.request('GET', '/jobs/' + job['job_id'],
            job_id=job['job_id'], session_id=job['session_id']), job)

    async def cancel(self, job):
        return self.snapshot(await self.request('POST', '/jobs/' + job['job_id'] + '/cancel',
            {'session_id': job['session_id']}, job_id=job['job_id'], session_id=job['session_id']), job)


class WorkerJobs:
    def __init__(self, store=None, client=None, context_loader=None):
        self.store = store or SQLJobStore()
        self.client = client or WorkerClient()
        self.context_loader = context_loader
        self._cleanup_tasks = set()
        self.recheck = True  # Whether some job may still need its outcome settled.

    async def _authorize(self, user_id, session_id):
        if self.context_loader:
            return await self.context_loader(user_id, session_id)
        from memory.execution_authorization import authoritative_context
        return await authoritative_context(user_id, session_id, allow_inactive_session=True)

    async def record_snapshot(self, job, snapshot):
        # A late running response cannot undo acknowledged cancellation.
        values = {'state': snapshot['state']}
        if snapshot['state'] in TERMINAL:
            values['exit_code'] = snapshot.get('exit_code', -1)
            values['output_hash'] = hashlib.sha256(snapshot.get('stdout', '').encode()).hexdigest()
            values['stderr_hash'] = hashlib.sha256(snapshot.get('stderr', '').encode()).hexdigest()
            if job.get('adapter_request_sha256') and snapshot['state'] in {'succeeded', 'failed'}:
                from security_tools.models import AdapterAttestation
                attestation = AdapterAttestation.model_validate(snapshot.get('adapter_attestation'))
                if (attestation.request_sha256 != job['adapter_request_sha256']
                        or attestation.registry_sha256 != job['adapter_registry_sha256']
                        or attestation.capability != job['adapter_capability']):
                    raise ValueError('Typed worker receipt binding mismatch')
                values['adapter_attestation'] = attestation.model_dump()
            if job.get('protected_http'):
                from worker.http_profile import public_receipt
                values['output_hash'] = hashlib.sha256(public_receipt(snapshot.get('stdout', '')).encode()).hexdigest()
                values['stderr_hash'] = hashlib.sha256(b'').hexdigest()
            if job.get('protected_http') and snapshot['state'] == 'succeeded':
                from worker.http_profile import cipher
                import base64
                receipt = json.loads(snapshot['stdout'])
                protected = receipt['protected_response']
                original = json.loads(cipher(settings.HTTP_REPLAY_KEY).decrypt(protected.encode()))
                raw = base64.b64decode(original['response_b64'], validate=True)
                if len(raw) > 32768 or hashlib.sha256(raw).hexdigest() != receipt['response_sha256']:
                    raise ValueError('Invalid authenticated HTTP receipt')
                values['protected_response'] = protected
                values['response_sha256'] = receipt['response_sha256']
            if job.get('scope', {}).get('program_policy'):
                import re
                statuses = re.findall(r'ARIA_HTTP_STATUS:(\d{3})', snapshot.get('stdout', ''))
                # Missing receipt status also stops further requests conservatively.
                values['overloaded'] = not statuses or statuses[-1] in {'000', '429'} or int(statuses[-1]) >= 500
        return await self.store.update(job['job_id'], values, expected=STATES - TERMINAL)

    async def cancel_job(self, job):
        if job['state'] in TERMINAL:
            return job
        if job['state'] == 'prepared':
            job = await self.store.update(job['job_id'], {'state': 'cancelled', 'cancel_requested': True}, expected={'prepared'})
            if job['state'] == 'cancelled':
                return job
        job = await self.store.update(job['job_id'], {'state': 'cancel_requested', 'cancel_requested': True}, expected=STATES - TERMINAL)
        if job['state'] in TERMINAL:
            return job
        if job['endpoint'] != settings.KALI_AGENT_URL or job.get('protocol') == 'legacy-execute':
            return await self.store.update(job['job_id'], {'state': 'unknown'}, expected=STATES - TERMINAL)
        try:
            snapshot = await self.client.cancel(job)
            return await self.record_snapshot(job, snapshot)
        except Exception:
            return await self.store.update(job['job_id'], {'state': 'unknown'}, expected=STATES - TERMINAL)

    async def _cancel_many(self, rows):
        # Commit every cancellation intent before waiting for any remote I/O.
        pending = [await self.store.update(j['job_id'], {'cancel_requested': True}, expected=STATES - TERMINAL)
                   for j in rows]
        future = asyncio.gather(*(self.cancel_job(j) for j in pending))
        self._cleanup_tasks.add(future)
        def done(completed):
            self._cleanup_tasks.discard(completed)
            if not completed.cancelled():
                completed.exception()  # Durable intents remain for recovery on failure.
        future.add_done_callback(done)
        return await asyncio.shield(future)

    async def drain_cleanup(self):
        await asyncio.gather(*list(self._cleanup_tasks), return_exceptions=True)

    async def cancel_session(self, user_id, session_id):
        await self._authorize(user_id, session_id)
        await self.store.fence(session_id)
        rows = [j for j in await self.store.list(session_id) if j['state'] not in TERMINAL]
        result = await self._cancel_many(rows)
        return {'cancelled': sum(j['state'] == 'cancelled' for j in result),
                'pending': sum(j['state'] not in TERMINAL for j in result),
                'jobs': [{'job_id': j['job_id'], 'state': j['state']} for j in result]}

    async def resume_session(self, user_id, session_id):
        await self._authorize(user_id, session_id)
        await self.store.fence(session_id, resume=True)

    async def status(self, user_id, session_id, job_id):
        await self._authorize(user_id, session_id)
        job = await self.store.get(job_id)
        if not job or job['session_id'] != session_id:
            raise HTTPException(403, 'Job access denied')
        return {'job_id': job_id, 'state': job['state'], 'cancel_requested': job.get('cancel_requested', False)}

    async def verify_receipt(self, user_id, session_id, job_id, stdout, stderr, exit_code):
        await self._authorize(user_id, session_id)
        job = await self.store.get(job_id)
        if (not job or job['session_id'] != session_id or job['state'] not in {'succeeded', 'failed'}
                or job.get('exit_code') != exit_code
                or job.get('output_hash') != hashlib.sha256(stdout.encode()).hexdigest()
                or job.get('stderr_hash') != hashlib.sha256(stderr.encode()).hexdigest()):
            raise HTTPException(403, 'Worker result does not match a durable receipt')
        return True

    async def list_status(self, user_id, session_id):
        await self._authorize(user_id, session_id)
        return [{'job_id': j['job_id'], 'state': j['state'], 'cancel_requested': j.get('cancel_requested', False)}
                for j in await self.store.list(session_id)]

    async def revoke_principal(self, user_id):
        """Internal cleanup after an authorized credential-revocation transaction."""
        rows = [j for j in await self.store.list() if j['user_id'] == user_id and j['state'] not in TERMINAL]
        for sid in {j['session_id'] for j in rows}:
            await self.store.fence(sid)
        result = await self._cancel_many(rows)
        return {'cancelled': sum(j['state'] == 'cancelled' for j in result),
                'pending': sum(j['state'] not in TERMINAL for j in result)}

    async def enforce_retention(self):
        for job in await self.store.list():
            if job.get('private_expires_at') and job.get('http_identity') and job.get('protocol') == 'jobs-v1':
                try:
                    await self.client.request('POST', '/jobs/' + job['job_id'] + '/retention',
                        {'session_id': job['session_id'], 'expires_at': job['private_expires_at']})
                except Exception:
                    import structlog
                    structlog.get_logger(__name__).warning('worker_retention_sync_pending')

    async def recover(self):
        # Recovery cancels/reconciles orphans, never replays a submission.
        jobs = await self.store.list()
        return [await self.cancel_job(j) for j in jobs if j['state'] not in TERMINAL]

    async def reconcile(self) -> int:
        """Settle jobs of unknown outcome once their worker answers again; returns how many remain open.

        The same operation as startup recovery, which a worker that returns later would miss: it
        cancels, or reads the outcome the worker recorded. It never submits, and a job that a live
        request is still driving is left alone.
        """
        now, remaining = time.time(), 0
        for job in await self.store.unsettled():
            if job['endpoint'] != settings.KALI_AGENT_URL or job.get('protocol') == 'legacy-execute':
                continue  # This worker cannot answer for it; the owner decides.
            orphaned = now > float(job.get('deadline') or now) + ORPHAN_GRACE_SECONDS
            if job['state'] not in {'unknown', 'cancel_requested'} and not orphaned:
                remaining += 1
                continue
            if job['state'] != 'prepared':
                await self.client.capabilities()  # While the worker is away this raises before any write.
            current = await self.cancel_job(job)
            remaining += current['state'] not in TERMINAL
            log.info('worker_job_reconciled', job_id=job['job_id'], session_id=job['session_id'], state=current['state'])
        return remaining

    async def reconcile_loop(self, interval: float = RECONCILE_SECONDS) -> None:
        while True:
            await asyncio.sleep(interval)
            if not self.recheck:
                continue
            self.recheck = False
            try:
                self.recheck = await self.reconcile() > 0 or self.recheck
            except Exception as exc:  # noqa: BLE001 - the worker or storage is still away.
                self.recheck = True
                log.warning('worker_reconciliation_pending', error_type=type(exc).__name__)

    async def execute(self, job_id, user_id, session_id, command, timeout, authorization_check=None):
        try:
            return await self._execute(job_id, user_id, session_id, command, timeout, authorization_check)
        except BaseException:
            self.recheck = True
            raise

    async def _execute(self, job_id, user_id, session_id, command, timeout, authorization_check=None):
        if command.startswith('aria-tool ') and authorization_check is None:
            raise HTTPException(403, 'Typed adapters require command-bound authorization')
        if authorization_check is not None:
            context = await authorization_check()
        else:
            context = await self._authorize(user_id, session_id)
        if (context or {}).get('scope', {}).get('review_only'):
            raise HTTPException(403, 'This mission is limited to retained information')
        job = {'job_id': job_id, 'user_id': user_id, 'session_id': session_id, 'state': 'prepared',
               'created_at': time.time(), 'deadline': time.time() + timeout,
               'endpoint': settings.KALI_AGENT_URL, 'protocol': settings.KALI_WORKER_PROTOCOL,
               'cancel_requested': False, 'revision': 0, 'scope': (context or {}).get('scope', {})}
        if command.startswith('aria-tool '):
            from security_tools.adapters import decode, sha256, contract_digest
            adapter, _ = decode(command)
            job.update(adapter_request_sha256=sha256(command), adapter_registry_sha256=contract_digest(),
                       adapter_capability=adapter.capability)
        if command.startswith('aria-http '):
            if settings.KALI_WORKER_PROTOCOL != 'jobs-v1':
                raise HTTPException(403, 'Authenticated HTTP requires jobs-v1')
            from memory.application_map import application_map
            from worker.http_profile import parse
            args = parse(command)
            current, token = await application_map.replay_material(session_id, user_id, args[1], args[2])
            if current != command:
                raise HTTPException(403, 'HTTP request binding changed')
            job['protected_http'] = token
            job['http_identity'] = args[1]
            job['http_capture'] = args[2]
            from worker.http_profile import cipher
            spec = json.loads(cipher(settings.HTTP_REPLAY_KEY).decrypt(token.encode()))
            from worker.http_profile import capability_for
            job['http_capability'] = capability_for(spec)
            job['private_expires_at'] = spec['expires_at']
        await self.store.create(job)  # failure denies dispatch
        try:
            if settings.KALI_WORKER_PROTOCOL == 'legacy-execute':
                # Legacy transports must still explicitly advertise executable tools.
                caps = await self.client.request('GET', '/capabilities')
            else:
                caps = await self.client.capabilities()
            if not isinstance(caps, dict):
                raise HTTPException(409, 'Worker capability information is unavailable')
            from orchestrator.worker_preflight import worker_preflight
            preflight = worker_preflight(command, job['scope'], caps)
            await self.store.update(job_id, {'worker_preflight': preflight}, expected={'prepared'})
            if preflight['status'] == 'blocked':
                raise HTTPException(409, {'code': preflight['reason_code'], 'message': preflight['message']})
            if command.startswith('aria-tool '):
                from security_tools.adapters import decode
                adapter, _ = decode(command)
                advertised = caps.get('typed_adapters', {})
                if (settings.KALI_WORKER_PROTOCOL != 'jobs-v1' or not isinstance(advertised, dict)
                        or type(advertised.get(adapter.capability)) is not int
                        or advertised.get(adapter.capability) != 1):
                    raise HTTPException(409, 'Worker typed adapter capability is unavailable')
                from security_tools.adapters import contract_digest
                from security_tools.intelligence import typed_contract
                if typed_contract(caps, contract_digest()) == 'mismatch':
                    # The worker decodes typed commands only under its own contract digest and
                    # would refuse this one as an invalid adapter; say so before dispatching.
                    raise HTTPException(409, {'code': 'worker_contract_mismatch',
                                              'message': 'API and worker typed-tool contracts differ'})
            if job.get('protected_http'):
                version = caps.get(job.get('http_capability', 'authenticated_http_version'))
                if type(version) is not int or version != 1:
                    raise HTTPException(409, 'Worker authenticated HTTP capability is unavailable')
            else:
                tools = caps.get('tools')
                try:
                    tool = shlex.split(command)[0]
                    if tool == 'aria-tool':
                        tool = adapter.name
                except (ValueError, IndexError):
                    raise HTTPException(409, 'Worker command capability cannot be determined') from None
                if not isinstance(tools, list) or tool not in tools:
                    raise HTTPException(409, 'Worker does not advertise the requested tool')
            version = caps.get('program_policy_version')
            if job['scope'].get('program_policy') and (type(version) is not int or version != 1):
                raise HTTPException(409, 'Worker must be upgraded for reviewed program policies')
            if authorization_check is not None:
                await authorization_check()
            job = await self.store.update(job_id, {'state': 'dispatching'}, expected={'prepared'})
            if job.get('cancel_requested') and job['state'] not in TERMINAL:
                job = await self.store.update(job_id, {'state': 'cancelled'}, expected=STATES - TERMINAL)
            if job['state'] != 'dispatching':
                return {'stdout': '', 'stderr': 'Cancelled before dispatch', 'exit_code': -1, 'job_id': job_id, 'status': job['state']}
            if settings.KALI_WORKER_PROTOCOL == 'legacy-execute':
                # Explicit compatibility mode: no remote termination guarantee.
                data = await self.client.request('POST', '/execute', {'command': command, 'session_id': session_id, 'timeout': timeout}, timeout+5)
                if not isinstance(data, dict) or type(data.get('exit_code')) is not int:
                    raise ValueError('Invalid legacy response')
                snapshot = {**data, 'stdout': str(data.get('stdout', ''))[:100000], 'stderr': str(data.get('stderr', ''))[:10000], 'state': 'succeeded' if data['exit_code'] == 0 else 'failed'}
            else:
                snapshot = await self.client.submit(job, command, timeout)
            while True:
                current = await self.record_snapshot(job, snapshot)
                if current['state'] in TERMINAL:
                    if job.get('protected_http'):
                        from worker.http_profile import public_receipt
                        snapshot = {**snapshot, 'stdout': public_receipt(snapshot.get('stdout', '')), 'stderr': ''}
                    return {**snapshot, 'job_id': job_id, 'status': current['state'],
                            'exit_code': -1 if current['state'] == 'cancelled' else snapshot.get('exit_code', -1)}
                if current.get('cancel_requested'):
                    current = await self.cancel_job(current)
                    if current['state'] in TERMINAL:
                        return {'stdout': '', 'stderr': 'Worker terminated' if current['state'] == 'cancelled' else 'Completed during cancellation',
                                'exit_code': current.get('exit_code', -1), 'job_id': job_id, 'status': current['state']}
                if time.time() >= job['deadline']:
                    await self.cancel_job(await self.store.get(job_id))
                    raise HTTPException(504, 'Job deadline exceeded; inspect cancellation status')
                await asyncio.sleep(0.2)
                snapshot = await self.client.status(job)
        except asyncio.CancelledError:
            await asyncio.shield(self.cancel_job(await self.store.get(job_id)))
            raise
        except httpx.HTTPStatusError as exc:
            current = await self.store.get(job_id)
            undispatched = bool(current) and current['state'] == 'prepared'
            if current and current['state'] not in TERMINAL:
                current = await self.cancel_job(current)
            if exc.response.status_code in {429, 503} and job['scope'].get('program_policy'):
                await self.store.update(job_id, {'overloaded': True})
            if undispatched and current['state'] == 'cancelled' and exc.response.status_code in {502, 503, 504}:
                raise HTTPException(503, 'Worker is unavailable; nothing was dispatched') from None
            if exc.response.status_code == 403:
                raise HTTPException(403, 'Worker rejected this command: check supported flags and engagement IP/port scope') from None
            raise HTTPException(502, 'Worker returned HTTP ' + str(exc.response.status_code)) from None
        except HTTPException:
            current = await self.store.get(job_id)
            if current and current["state"] not in TERMINAL:
                await self.cancel_job(current)
            raise
        except Exception:
            current = await self.store.get(job_id)
            undispatched = bool(current) and current['state'] == 'prepared'
            if current and current['state'] not in TERMINAL:
                current = await self.cancel_job(current)
            if undispatched and current['state'] == 'cancelled':
                # A prepared job can no longer be dispatched, so its outcome is certain.
                raise HTTPException(503, 'Worker is unavailable; nothing was dispatched') from None
            import structlog
            structlog.get_logger(__name__).exception(
                'worker job transport failed', job_id=job_id,
                protocol=job.get('protocol'),
            )
            raise HTTPException(502, 'Worker job failed; inspect durable job status') from None


worker_jobs = WorkerJobs()
