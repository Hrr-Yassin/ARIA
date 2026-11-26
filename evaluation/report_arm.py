"""One evaluation arm in one source tree. Copied into the baseline tree so both engines use the same harness."""
import asyncio
import importlib
import json
import logging
import sys
from unittest.mock import patch

import structlog

SETS = {'mapping_development': 'autonomy_scenarios', 'mapping_holdout_1': 'autonomy_holdout', 'mapping_holdout_2': 'autonomy_holdout2',
        'findings_development': 'interpretation_scenarios', 'findings_holdout': 'interpretation_holdout',
        'confirmation_development': 'confirmation_scenarios', 'confirmation_holdout': 'confirmation_holdout'}


async def main(goal: str, browser: bool, runs: int, sets: list[str]) -> list[dict]:
    from config.settings import settings
    from evaluation import autonomy_eval as harness
    original, rows = harness.score, []

    def score(served, status, receipts, started):
        row = original(served, status, receipts, started)
        surface = status.get('surface') or {}
        row.update(candidates=[[item['category'], item['endpoint'], item.get('confirmation', 'not_applicable')] for item in status.get('candidates', [])],
                   issues=sorted([list(item) for item in getattr(served.app, 'issues', ())]), steps=status['steps_taken'],
                   access_controlled=len(surface.get('access_controlled', [])), dispatched=len(receipts.dispatched), distinct=len(set(receipts.dispatched)))
        row.pop('browser', None)
        return row
    with patch.object(harness, 'score', score):
        for name in sets:
            for factory in importlib.import_module('evaluation.' + SETS[name]).APPS:
                if hasattr(settings, 'BROWSER_DISCOVERY_ENABLED'):
                    with patch.object(settings, 'BROWSER_DISCOVERY_ENABLED', browser):
                        row = await harness.run(factory, goal, 12, runs=runs)
                else:
                    row = await harness.run(factory, goal, 12)
                rows.append({'set': name, **row})
                print(name, row['app'], file=sys.stderr, flush=True)
    return rows


if __name__ == '__main__':
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    print(json.dumps(asyncio.run(main(**json.loads(sys.argv[1])))))
