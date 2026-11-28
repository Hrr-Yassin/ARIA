"""Launch separately: uvicorn worker.app:app --host 127.0.0.1 --port 7001 --workers 1."""
import asyncio
import hmac
import json
import os
from contextlib import asynccontextmanager
from uuid import UUID
from pathlib import Path

from fastapi import Depends, FastAPI, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from worker.policy import networks, ports
from worker.runtime import DockerRuntime
from worker.service import WorkerService
from worker.store import JobStore
from worker.ownership import ControllerLock


class Submission(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    job_id: str
    session_id: str
    command: str = Field(min_length=1, max_length=4096)
    timeout: int = Field(ge=1, le=300)
    scope: dict
    protected_http: str | None = Field(default=None, max_length=12000)


class Retention(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    session_id: str
    expires_at: str = Field(max_length=50)


class Cancellation(BaseModel):
    model_config = ConfigDict(extra='forbid', strict=True)
    session_id: str


def identifier(value: str) -> str:
    try:
        if str(UUID(value)) != value:
            raise ValueError()
    except (ValueError, TypeError, AttributeError):
        raise HTTPException(422, 'Canonical UUID required') from None
    return value


async def body(request: Request, model: type[BaseModel]) -> dict:
    data = bytearray()
    async for chunk in request.stream():
        if len(data) + len(chunk) > 16384:
            raise HTTPException(413, 'Worker request exceeds 16 KiB')
        data.extend(chunk)
    try:
        return model.model_validate_json(bytes(data)).model_dump()
    except ValidationError:
        # Do not reflect commands, credentials or raw validation input.
        raise HTTPException(422, 'Invalid worker request') from None


def stop_without_ownership() -> None:
    """End this process at once: it can no longer record anything or fence a second worker.

    A service manager restarts it (Restart=on-failure), and startup recovery then cancels what it left
    behind. Staying up would only answer 503 and leave containers running until someone noticed.
    """
    os.write(2, b'Worker database ownership was lost; stopping so that a restart can reconcile\n')
    os._exit(70)


def create_app(service: WorkerService | None = None, token: str | None = None,
               on_ownership_lost=stop_without_ownership) -> FastAPI:
    @asynccontextmanager
    async def lifespan(app):
        if service is None:
            secret = os.environ['KALI_AGENT_TOKEN']
            if len(secret) < 32 or len(set(secret)) < 8:
                raise RuntimeError('Use a random worker token of at least 32 characters')
            ceiling = json.loads(os.environ['WORKER_ALLOWED_NETWORKS'])
            allowed_ports = json.loads(os.environ['WORKER_ALLOWED_PORTS'])
            networks(ceiling)
            ports(allowed_ports)
            store = JobStore(os.environ['WORKER_DATABASE_URL'])
            ownership = ControllerLock(os.environ.get('WORKER_STATE_DIR',
                str(Path.home() / '.local/state/aria-worker')))
            runtime = DockerRuntime(os.environ['WORKER_IMAGE'], os.environ.get('WORKER_NETWORK', 'bridge'),
                                    os.environ.get('WORKER_RUNTIME', 'docker'))
            try:
                ownership.open()
                await store.open()
                await runtime.check()
                from security_tools.worker_profiles import load_profiles
                profiles = load_profiles(os.environ.get('WORKER_ADAPTER_PROFILES'))
                for profile in profiles.values():
                    code, _, _ = await runtime.cli('image', 'inspect', profile.image_id)
                    if code:
                        raise RuntimeError('Configured adapter image is not installed')
                app.state.service = WorkerService(store, runtime, ceiling, allowed_ports, profiles=profiles)
                app.state.token = secret
                await app.state.service.recover()
            except BaseException:
                await store.close()
                ownership.close()
                raise
        async def monitor():
            while True:
                try:
                    await app.state.service.sweep()
                    app.state.healthy = True
                except Exception:
                    app.state.healthy = False
                    if getattr(app.state.service.store, 'lost', False):
                        on_ownership_lost()
                await asyncio.sleep(.5)
        app.state.healthy = True
        task = asyncio.create_task(monitor())
        try:
            yield
        finally:
            task.cancel()
            await asyncio.gather(task, return_exceptions=True)
            try:
                await app.state.service.recover()
            finally:
                if service is None:
                    try:
                        await store.close()
                    finally:
                        ownership.close()

    app = FastAPI(title='ARIA isolated worker', docs_url=None, redoc_url=None,
                  openapi_url=None, lifespan=lifespan)
    app.state.service, app.state.token, app.state.healthy = service, token, True

    async def authenticate(request: Request):
        header = request.headers.get('authorization', '')
        expected = app.state.token
        if not expected or not hmac.compare_digest(header.encode(), ('Bearer ' + expected).encode()):
            raise HTTPException(401, 'Worker authentication required')

    @app.get('/capabilities', dependencies=[Depends(authenticate)])
    async def capabilities(include_image_inventory: bool = False):
        if not app.state.healthy:
            raise HTTPException(503, 'Worker reconciliation unavailable')
        from worker.http_profile import available, specialties_available
        from security_tools.adapters import ADAPTERS, contract_digest

        try:
            typed_registry_sha256 = contract_digest()
        except OSError:
            typed_registry_sha256 = None
        profiles = app.state.service.profiles
        inventory = {}
        if include_image_inventory:
            try:
                installed = await app.state.service.runtime.installed_images() if profiles else set()
            except (OSError, RuntimeError, TimeoutError):
                inventory['typed_image_inventory'] = {'status': 'unavailable'}
            else:
                inventory['typed_image_inventory'] = {'status': 'checked', 'images': {
                    ADAPTERS[name].capability: profile.image_id in installed for name, profile in profiles.items()}}
        return {'specialist_http_version': 1 if specialties_available() else 0, 'authenticated_http_version': 1 if available() else 0, 'protocol': 'aria-jobs-v1', 'idempotency': True, 'cancellation': True,
                'execution_constraints': {'version': 1, 'networks': list(app.state.service.ceiling),
                                          'tcp_ports': sorted(app.state.service.allowed_ports)},
                'network_scope': True, 'program_policy_version': 1,
                'tools': sorted({'curl', 'nmap', *profiles}), 'max_timeout': 300,
                'typed_registry_sha256': typed_registry_sha256,
                **inventory,
                'typed_adapters': {ADAPTERS[name].capability: 1 for name in profiles},
                'typed_profile_pins': {
                    ADAPTERS[name].capability: {'declared_version': profile.tool_version, 'image_id': profile.image_id}
                    for name, profile in profiles.items()}}

    @app.post('/jobs', dependencies=[Depends(authenticate)])
    async def submit(request: Request):
        if not app.state.healthy:
            raise HTTPException(503, 'Worker reconciliation unavailable')
        data = await body(request, Submission)
        identifier(data['job_id'])
        identifier(data['session_id'])
        if data['protected_http'] is None:
            data.pop('protected_http')
        return await app.state.service.submit(data)

    @app.post('/jobs/{job_id}/retention', dependencies=[Depends(authenticate)])
    async def retention(job_id: str, request: Request):
        data = await body(request, Retention)
        return await app.state.service.retention(identifier(job_id), identifier(data['session_id']), data['expires_at'])

    @app.get('/jobs/{job_id}', dependencies=[Depends(authenticate)])
    async def status(job_id: str):
        return await app.state.service.status(identifier(job_id))

    @app.post('/jobs/{job_id}/cancel', dependencies=[Depends(authenticate)])
    async def cancel(job_id: str, request: Request):
        data = await body(request, Cancellation)
        return await app.state.service.cancel(identifier(job_id), identifier(data['session_id']))

    return app


app = create_app()
