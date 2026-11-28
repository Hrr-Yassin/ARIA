"""A worker that lost its database lock stops instead of answering 503 until someone notices. Offline."""
import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock

from tests.support import OfflineCase
from tests.test_worker_server import FakeRuntime, MemoryStore
from worker.app import create_app
from worker.service import WorkerService
from worker.store import JobStore


class WorkerOwnershipTests(OfflineCase):
    async def test_a_worker_that_lost_its_lock_stops_instead_of_waiting_for_someone(self):
        for lost, sweep_fails, expected in ((True, True, True), (False, True, False), (True, False, False), (False, False, False)):
            with self.subTest(lost=lost, sweep_fails=sweep_fails):
                store, stopped = MemoryStore(), []
                store.lost = lost
                service = WorkerService(store, FakeRuntime(), ['192.0.2.0/24'], [8080])
                if sweep_fails:
                    service.sweep = AsyncMock(side_effect=RuntimeError('Worker database ownership was lost'))
                app = create_app(service, 'ephemeral-worker-token-for-offline-tests', on_ownership_lost=lambda: stopped.append(True))
                async with app.router.lifespan_context(app):
                    await asyncio.sleep(0.05)
                    self.assertEqual((bool(stopped), app.state.healthy), (expected, not sweep_fails))

    def test_ownership_is_lost_only_with_its_connection(self):
        store = JobStore('postgresql+asyncpg://127.0.0.1:1/z')
        self.assertTrue(store.lost)
        for closed, invalidated, lost in ((False, False, False), (True, False, True), (False, True, True)):
            store.owner = SimpleNamespace(closed=closed, invalidated=invalidated)
            self.assertEqual(store.lost, lost)
