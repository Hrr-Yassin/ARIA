"""Report-only ablations on ARIA's own app: extraction sources and precision of `known`."""
import os

if __name__ == '__main__':
    from evaluation.autonomy_selfapp import DEAD
    os.environ.update(DEAD)
    import json
    import runpy
    import orchestrator.investigation_frontier as frontier
    from evaluation import autonomy_eval
    from api.main import app
    every = {frontier.template(route.path) for route in app.routes if getattr(route, 'path', None)}
    if os.environ.get('NO_OPENAPI'):
        frontier.SEEDS = tuple(seed for seed in frontier.SEEDS if 'openapi' not in seed)
    if os.environ.get('NO_TEMPLATES'):
        import re
        frontier.TEMPLATE_LITERAL = re.compile(r'(?!)')
        frontier.CONCATENATED = re.compile(r'(?!)')
    original = autonomy_eval.score

    def score(served, status, receipts, started):
        known = {frontier.template(item) for item in (status.get('surface') or {}).get('known', [])}
        api = {item for item in known if item.startswith('/api/')}
        print(json.dumps({'known_templates': len(known), 'real': len(known & every),
                          'api_known': len(api), 'api_real': len(api & every),
                          'not_real_sample': sorted(known - every)[:25]}))
        for item in status.get('candidates', []):
            print('CANDIDATE', item['category'], item['endpoint'], item['signals'])
        return original(served, status, receipts, started)
    autonomy_eval.score = score
    runpy.run_module('evaluation.autonomy_selfapp', run_name='__main__')
