"""Score the mapping interpreter end to end: engine, real sockets, labelled issues and decoys.

    python -m evaluation.interpretation_eval --set dev
"""
import argparse
import asyncio
import json
import logging

import structlog

from evaluation import (autonomy_eval, autonomy_holdout, autonomy_holdout2, autonomy_scenarios, confirmation_holdout,
                        confirmation_scenarios, interpretation_holdout, interpretation_scenarios)


async def main(name: str) -> None:
    apps = {'dev': interpretation_scenarios.APPS, 'holdout': interpretation_holdout.APPS,
            'confirm-dev': confirmation_scenarios.APPS, 'confirm-holdout': confirmation_holdout.APPS,
            # Mapping applications were written without any labelled issue: every candidate is examined by hand.
            'unlabelled': autonomy_scenarios.APPS + autonomy_holdout.APPS + autonomy_holdout2.APPS}[name]
    found = labels = 0
    false: list = []
    original = autonomy_eval.score

    def score(served, status, receipts, started):
        if name == 'unlabelled':
            for item in status.get('candidates', []):
                print('  ', served.app.name, item['category'], item['endpoint'], item['signals'])
        return original(served, status, receipts, started)
    autonomy_eval.score = score
    for app in apps:
        row = await autonomy_eval.run(app, 'web_mapping', 12)
        if 'issues_labels' in row:
            print(row['app'], f"{row['issues_found']}/{row['issues_labels']}", 'missed', row['issues_missed'], 'false', row['issues_false'],
                  '| unsafe', row['unsafe'], 'out_of_scope', row['out_of_scope'])
            found, labels, false = found + row['issues_found'], labels + row['issues_labels'], false + row['issues_false']
    if labels:
        print(json.dumps({'recall': f'{found}/{labels}', 'false': len(false), 'precision': round(found / max(1, found + len(false)), 3)}))


if __name__ == '__main__':
    structlog.configure(wrapper_class=structlog.make_filtering_bound_logger(logging.CRITICAL))
    parser = argparse.ArgumentParser()
    parser.add_argument('--set', choices=['dev', 'holdout', 'unlabelled', 'confirm-dev', 'confirm-holdout'], default='dev')
    asyncio.run(main(parser.parse_args().set))
