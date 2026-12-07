"""OpenRouter admission, credential quotas and durable model accounting."""
import time
import asyncio
import uuid
from datetime import datetime, timezone
from typing import Dict, List, Optional
from dataclasses import dataclass, field
from contextvars import ContextVar

import structlog
from fastapi import HTTPException
from cryptography.fernet import Fernet, MultiFernet, InvalidToken

from config.settings import settings
from llm.planner_errors import budget_error, public_error
from llm.openrouter_client import OpenRouterClient
from llm.mission_understanding import mission_extraction
from llm.saved_review_privacy import (
    PreparedReview, ReviewPrivacyError, SECRET_LITERAL, prepared_review, require, saved_review,
    validate_review_json, wrap_engagement_data,
)

log = structlog.get_logger(__name__)
# Older evaluation scripts still set this marker. Application admission always requires OpenRouter.
openrouter_only: ContextVar[bool] = ContextVar('openrouter_only', default=True)
TASK_TIERS = {
    "intent_classification": 0,
    "kb_query": 0,
    "dedup_check": 0,
    "parse_output": 0,
    "output_analysis": 1,
    "next_step_suggestion": 1,
    "vuln_validation": 1,
    "chat_reply": 1,
    "mission_understanding": 1,
    "cve_reasoning": 2,
    "exploit_reasoning": 3,
    "attack_planning": 3,
    "code_generation": 3,
    "post_exploit_strategy": 3,
    "report_generation": 3,
    "react_reasoning": 3,
}

DEFAULT_TASK = "output_analysis"


@dataclass
class KeyState:
    provider: str
    key_id: str
    encrypted_key: str
    decrypted_key: str = ""
    requests_used: int = 0
    requests_limit: int = 30
    last_used: float = 0
    cooldown_until: float = 0
    last_error: str = ""
    is_active: bool = True
    label: str = ""


@dataclass
class UserPool:
    user_id: str
    keys: List[KeyState] = field(default_factory=list)
    current_provider: str = ""


class LLMPoolManager:
    """Select an owner’s usable OpenRouter credential before each model call."""

    def __init__(self):
        self._pools: Dict[str, UserPool] = {}
        self._locks = {}
        self._request_slots = asyncio.Semaphore(settings.LLM_MAX_CONCURRENT_REQUESTS)
        try:
            self._fernet = MultiFernet([Fernet(settings.FERNET_KEY.encode()),
                                        *(Fernet(k.encode()) for k in settings.FERNET_PREVIOUS_KEYS)])
        except Exception:
            raise ValueError("A persistent valid FERNET_KEY is required") from None

    def encrypt_key(self, api_key: str) -> str:
        return self._fernet.encrypt(api_key.encode()).decode()

    def decrypt_key(self, encrypted: str) -> str:
        try:
            return self._fernet.decrypt(encrypted.encode()).decode()
        except (InvalidToken, ValueError, TypeError):
            raise ValueError("Provider key decryption failed; check encryption configuration") from None

    def load_user_keys(self, user_id: str, db_keys: list):
        pool = UserPool(user_id=user_id)
        for k in db_keys:
            try:
                self.decrypt_key(k.encrypted_key)
                decryptable = True
            except ValueError:
                decryptable = False
            state = KeyState(
                provider=k.provider,
                key_id=k.id,
                encrypted_key=k.encrypted_key,
                decrypted_key="",
                requests_used=k.requests_used or 0,
                requests_limit=k.requests_limit if k.requests_limit is not None else 30,
                cooldown_until=k.cooldown_until.timestamp() if k.cooldown_until else 0,
                last_error=(k.last_error or "") if decryptable else "key_unavailable",
                is_active=bool(k.is_active) and decryptable,
                label=k.label or "",
            )
            pool.keys.append(state)
        self._pools[user_id] = pool

    def get_pool(self, user_id: str) -> Optional[UserPool]:
        return self._pools.get(user_id)

    # ── Key selection ───────────────────────────────────────────────────
    def _find_best_key(self, pool: UserPool) -> Optional[KeyState]:
        now = time.time()
        candidates = (key for key in pool.keys if key.provider == 'openrouter' and key.is_active
                      and key.cooldown_until <= now and key.requests_used < key.requests_limit)
        return max(candidates, key=lambda key: key.requests_limit - key.requests_used, default=None)

    @staticmethod
    def _key_error(pool: UserPool | None) -> str:
        return 'all_exhausted' if pool and any(key.provider == 'openrouter' for key in pool.keys) else 'no_keys'

    # ── Query (default, v9-compatible) ──────────────────────────────────
    async def query(self, user_id: str, prompt: str, system: str = "") -> dict:
        """Back-compat wrapper — routes through DEFAULT_TASK."""
        return await self.query_for_task(user_id, DEFAULT_TASK, prompt, system)

    # ── Query (v10 task-based) ──────────────────────────────────────────
    async def refresh_user_keys(self, user_id):
        from api.auth import current_identity
        from memory.database_models import UserAPIKey, async_session
        from sqlalchemy import select
        await current_identity(user_id)
        async with async_session() as db:
            rows = (await db.execute(select(UserAPIKey).where(UserAPIKey.user_id == user_id))).scalars().all()
            self.load_user_keys(user_id, rows)

    async def _reserve_key(self, user_id, key_id):
        from memory.database_models import UserAPIKey, async_session
        from sqlalchemy import or_, update
        async with async_session() as db:
            result = await db.execute(update(UserAPIKey).where(
                UserAPIKey.id == key_id, UserAPIKey.user_id == user_id,
                UserAPIKey.provider == 'openrouter', UserAPIKey.is_active.is_(True),
                UserAPIKey.requests_used < UserAPIKey.requests_limit,
                or_(UserAPIKey.cooldown_until.is_(None),
                    UserAPIKey.cooldown_until <= datetime.now(timezone.utc).replace(tzinfo=None)))
                .values(requests_used=UserAPIKey.requests_used + 1))
            await db.commit()
            return result.rowcount == 1

    async def query_for_task(self, user_id: str, task_type: str, prompt: str, system: str = "") -> dict:
        from security.redaction import redact, deployment_secrets
        from memory.access_scope import owned_session_ids
        from memory.attack_knowledge_base import attack_kb
        queued = time.monotonic_ns()
        async with self._request_slots, self._locks.setdefault(user_id, asyncio.Lock()):
            preparing = time.monotonic_ns()
            queue_ms = (preparing - queued) / 1e6
            context_ms = None
            def finish(result):
                timing = {'queue_wait_ms': queue_ms, 'request_context_ms': context_ms
                    if context_ms is not None else (time.monotonic_ns() - preparing) / 1e6}
                log.info('model_request_timing', logical_request_id=result.get('logical_request_id'),
                         queue_wait_ms=timing['queue_wait_ms'], request_context_ms=timing['request_context_ms'])
                return {**result, 'request_timings': timing}
            try:
                await self.refresh_user_keys(user_id)
                secrets = deployment_secrets()
                for key in self._pools.get(user_id, UserPool(user_id)).keys:
                    try:
                        secrets.append(self.decrypt_key(key.encrypted_key))
                    except ValueError:
                        continue
                for sid in await owned_session_ids(user_id):
                    for host in attack_kb.get_all_hosts(sid):
                        for credential in host.credentials:
                            secrets.extend([credential.get('password', ''), credential.get('hash_value', '')])
                protected_review = saved_review.get()
                extraction = mission_extraction.get()
                if extraction:
                    require(not protected_review and task_type == 'mission_understanding')
                    extraction.validate(prompt, system, secrets)
                    context_ms = (time.monotonic_ns() - preparing) / 1e6
                    return finish(await self._query_for_task(user_id, task_type, wrap_engagement_data(prompt), system))
                if protected_review:
                    from llm.base_llm import response_schema
                    validate_review_json(prompt, wrapped=False, secrets=secrets)
                    require(bool(system) and not SECRET_LITERAL.search(system) and
                            redact(prompt, secrets) == prompt and redact(system, secrets) == system)
                    require(not response_schema.get())
                prompt = wrap_engagement_data(redact(prompt, secrets))
                system = redact(system, secrets)
                if protected_review:
                    validate_review_json(prompt, wrapped=True, secrets=secrets)
                context_ms = (time.monotonic_ns() - preparing) / 1e6
                if not protected_review:
                    return finish(await self._query_for_task(user_id, task_type, prompt, system))
                token = prepared_review.set(PreparedReview(prompt, system))
                try:
                    return finish(await self._query_for_task(user_id, task_type, prompt, system))
                finally:
                    prepared_review.reset(token)
            except ReviewPrivacyError:
                code = 'mission_excerpt_rejected' if mission_extraction.get() else 'saved_review_privacy_rejected'
                return finish({'success': False, 'content': '', 'error': code})
            except HTTPException as exc:
                return finish({'success': False, 'content': '', 'error': budget_error(exc)})
            except Exception:
                return finish({'success': False, 'content': '', 'error': 'provider_authorization_or_storage_unavailable'})

    async def planner_preflight(self, user_id, session_id):
        """Read-only admission check without a provider call or quota reservation."""
        from llm.engagement_budget import engagement_context, model_accounting

        token = engagement_context.set({'session_id': session_id, 'owner': user_id})
        try:
            if settings.LLM_ROUTING == 'local':
                return {'ready': False, 'code': 'openrouter_required', 'message': public_error('openrouter_required')}
            await self.refresh_user_keys(user_id)
            pool = self._pools.get(user_id)
            key = self._find_best_key(pool) if pool else None
            if not key:
                code = self._key_error(pool)
                return {'ready': False, 'code': code, 'message': public_error(code)}
            model = settings.OPENROUTER_MODEL
            await model_accounting.reserve(user_id, 'openrouter', model, '', '', check_only=True)
            return {'ready': True, 'provider': 'openrouter', 'model': model}
        except HTTPException as exc:
            code = budget_error(exc)
            return {'ready': False, 'code': code, 'message': public_error(code)}
        except Exception:
            code = 'provider_authorization_or_storage_unavailable'
            return {'ready': False, 'code': code, 'message': public_error(code)}
        finally:
            engagement_context.reset(token)

    async def _query_for_task(self, user_id: str, task_type: str,
                             prompt: str, system: str = "") -> dict:
        from llm.engagement_budget import model_request_context
        logical = {'id': str(uuid.uuid4()), 'reserved_attempts': 0}
        token = model_request_context.set(logical)
        try:
            result = await self._route_for_task(user_id, task_type, prompt, system)
            return {**result, 'logical_request_id': logical['id'],
                    'reserved_attempts': logical['reserved_attempts']}
        finally:
            model_request_context.reset(token)

    async def _route_for_task(self, user_id: str, task_type: str,
                             prompt: str, system: str = "") -> dict:
        """Admit at most one physical generation on the chosen OpenRouter model."""
        from llm.engagement_budget import model_accounting
        from llm.request_metrics import safe_timings
        from llm.validation_budget import current_budget

        tier = TASK_TIERS.get(task_type, TASK_TIERS[DEFAULT_TASK])
        refused = {'success': False, 'content': '', 'provider': 'none', 'task_type': task_type, 'tier': tier}
        if tier == 0:
            return {**refused, 'error': 'no_llm_needed_for_task'}

        extraction = mission_extraction.get()
        if task_type == 'mission_understanding' and extraction is None:
            return {**refused, 'error': 'mission_excerpt_rejected'}
        if settings.LLM_ROUTING == 'local' and extraction is None:
            return {**refused, 'error': 'openrouter_required'}

        pool = self._pools.get(user_id)
        key = self._find_best_key(pool) if pool else None
        if not key:
            return {**refused, 'error': self._key_error(pool)}
        model = extraction.model if extraction else settings.OPENROUTER_MODEL
        if saved_review.get() or extraction:
            await model_accounting.reserve(user_id, 'openrouter', model, prompt, system, check_only=True)
        while not await self._reserve_key(user_id, key.key_id):
            key.is_active = False
            key = self._find_best_key(pool)
            if not key:
                return {**refused, 'error': 'all_exhausted'}
        budget = current_budget.get()
        if budget is not None and not budget.reserve(prompt, system, 4096):
            return {**refused, 'error': 'validation_budget_exhausted'}
        client = OpenRouterClient(api_key=self.decrypt_key(key.encrypted_key), model=model,
                                  temperature=settings.LLM_TEMPERATURE)
        attempt = await model_accounting.reserve(user_id, 'openrouter', model, prompt, system,
                                                 provider_key_id=key.key_id)
        client.tariff = attempt.get('tariff')
        result = {'success': False, 'content': '', 'error': 'provider_request_failed'}
        attempt_started = time.monotonic_ns()
        try:
            result = await client.query(prompt, system)
            if budget is not None:
                budget.record(result.get('tokens_used', 0))
        except asyncio.CancelledError:
            raise
        except Exception:
            log.warning('LLM exception', provider='openrouter', error='provider_request_failed')
        finally:
            # Preserve the durable reservation when settlement fails or usage is missing.
            if not isinstance(result, dict):
                result = {'success': False, 'content': '', 'error': 'provider_request_failed'}
            result['timings'] = {**safe_timings(result.get('timings')),
                                 'pool_attempt_ms': (time.monotonic_ns() - attempt_started) / 1e6}
            result['attempt_id'] = attempt['id']
            await model_accounting.settle(attempt, result)

        key.requests_used += 1
        key.last_used = time.time()
        key.last_error = '' if result.get('success') else public_error(result.get('error'))
        pool.current_provider = 'openrouter'
        return {**result, 'provider': 'openrouter', 'model': model, 'key_label': key.label,
                'task_type': task_type, 'tier': tier}

    # ── Status (for /api/status UI) ─────────────────────────────────────
    def get_status(self, user_id: str) -> list:
        pool = self._pools.get(user_id)
        if not pool:
            return []
        now = time.time()
        status = []
        for key in pool.keys:
            remaining = max(0, key.requests_limit - key.requests_used)
            cooldown_remaining = max(0, int(key.cooldown_until - now))
            state = "active"
            if key.provider != 'openrouter':
                state = 'retired'
            elif cooldown_remaining > 0:
                state = f"cooldown ({cooldown_remaining}s)"
            elif remaining <= 0:
                state = "exhausted"
            elif not key.is_active:
                state = "disabled"
            status.append({
                "key_id": key.key_id,
                "provider": key.provider,
                "label": key.label,
                "state": state,
                "remaining": remaining,
                "limit": key.requests_limit,
                "used": key.requests_used,
                "last_error": key.last_error,
                "is_current": key.provider == pool.current_provider == 'openrouter',
            })
        return status

    def all_offline(self, user_id: str) -> bool:
        pool = self._pools.get(user_id)
        return pool is None or self._find_best_key(pool) is None


# Global singleton
pool_manager = LLMPoolManager()
