"""Map ARIA's own web application as a target not written for this evaluation.

Ground truth is FastAPI's GET route table. The database and Redis addresses point at
a closed loopback port, so no real engagement data can be read. Report-only: the
frontier must not be tuned to this application.
"""
import os

DEAD = {'DATABASE_URL': 'postgresql+asyncpg://none:none@127.0.0.1:1/none', 'REDIS_URL': 'redis://127.0.0.1:1/0'}

if __name__ == '__main__':
    os.environ.update(DEAD)
    import asyncio
    import contextlib
    import json
    import logging
    import socket
    import threading
    import time
    from types import SimpleNamespace

    import structlog
    import uvicorn
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    from api.main import app
    from config.settings import settings
    from evaluation import autonomy_eval
    from orchestrator.investigation_frontier import template
    assert settings.DATABASE_URL == DEAD['DATABASE_URL'] and settings.REDIS_URL == DEAD['REDIS_URL']

    def routes(items, prefix=''):
        for route in items:
            if 'GET' in (getattr(route, 'methods', None) or ()):
                yield template(prefix + route.path)
    labels = {path for path in routes(app.routes) if not path.startswith(('/docs', '/redoc', '/openapi'))}

    class Target:
        """Same surface as autonomy_scenarios.Served, backed by a real ASGI application."""

        def __init__(self, scenario):
            self.app, self.log, self.decoy_log = scenario, [], []
            sock = socket.socket()
            sock.bind(('127.0.0.1', 0))
            self.port = sock.getsockname()[1]
            self.origin = f'http://127.0.0.1:{self.port}'

            async def logged(scope, receive, send):
                if scope['type'] == 'http':
                    query = scope['query_string'].decode()
                    self.log.append((scope['method'], scope['path'] + ('?' + query if query else ''), time.time()))
                await app(scope, receive, send)
            self.server = uvicorn.Server(uvicorn.Config(logged, lifespan='off', loop='none', log_level='critical'))
            threading.Thread(target=lambda: self.server.run(sockets=[sock]), daemon=True).start()
            while not self.server.started:
                time.sleep(0.05)

        def close(self):
            self.server.should_exit = True

    autonomy_eval.Served = Target
    for budget in [int(item) for item in os.environ.get('BUDGETS', '12,40').split(',')]:
        row = asyncio.run(autonomy_eval.run(
            lambda: SimpleNamespace(name='aria', labels=labels, object_refs=set(), unsafe=set()), 'web_mapping', budget,
            mutate=contextlib.nullcontext(), runs=int(os.environ.get('RUNS', '1'))))
        row.pop('missed', None)
        print(json.dumps(row))
