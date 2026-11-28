"""Remove one mapping mechanism at a time and require a regression test to notice.

Mutations exist only in memory (an import hook in a child process); no file changes.

    python -m evaluation.mapping_mutations
"""
import os
import subprocess
import sys
import tempfile
from concurrent.futures import ThreadPoolExecutor

FRONTIER, ENGINE = 'orchestrator/investigation_frontier.py', 'agents/autonomous_engine.py'
BROWSER, CAMPAIGN = 'orchestrator/browser_discovery.py', 'orchestrator/campaign_supervisor.py'
INTERPRET, RESEARCH = 'orchestrator/receipt_interpretation.py', 'memory/research.py'
MUTATIONS = [
    ('state-change rule', FRONTIER, 'if unsafe(path, query):', 'if False:'),
    ('leading verb of a compound', FRONTIER, 'pieces and (pieces[0] in VERBS or pieces[-1] in STRONG)', 'pieces and (pieces[-1] in STRONG)'),
    ('trailing verb of a compound', FRONTIER, 'pieces and (pieces[0] in VERBS or pieces[-1] in STRONG)', 'pieces and (pieces[0] in VERBS)'),
    ('verb joined to its object', FRONTIER, 'or any(JOINED.fullmatch(piece) for piece in pieces)):', '):'),
    ('camel case is a compound', FRONTIER, "COMPOUND = re.compile(r'[-_]|(?<=[a-z0-9])(?=[A-Z])|(?<=[A-Z])(?=[A-Z][a-z])')", "COMPOUND = re.compile(r'[-_]')"),
    ('ordinary words are not verbs', FRONTIER, "(?!(?:d|s|r|rs|ds|ed|es|er|ers|ing|led|ling|ting|lation|lations|able)$)", ""),
    ('verbs in the query', FRONTIER, "words += [word for pair in query.split('&') for word in pair.split('=')]", 'pass'),
    ('origin rule', FRONTIER, 'if origin not in self.origins:\n            if origin and', 'if not origin:\n            if origin and'),
    ('strict path characters', FRONTIER, "if not SAFE_PATH.fullmatch(path) or '//' in path", "if '//' in path"),
    ('strict query characters', FRONTIER, 'if SAFE_PAIR.fullmatch(pair)]', 'if pair]'),
    ('template sampling', FRONTIER, 'PER_TEMPLATE = 2', 'PER_TEMPLATE = 10**6'),
    ('depth and repetition limit', FRONTIER, 'if len(segments) > MAX_DEPTH or any(segments.count(part) > 2 for part in segments):', 'if False:'),
    ('queue bound', FRONTIER, 'if len(self.queue) >= MAX_QUEUE:', 'if False:'),
    ('404 withdraws a claim', FRONTIER, 'self.absent.add(name)\n            self.known.pop(name, None)', 'pass'),
    ('missing object keeps its route', FRONTIER, "elif '{id}' not in name and set", 'elif set'),
    ('identical pages add links once', FRONTIER, 'if digest not in self.bodies else', 'if True else'),
    ('source yield', FRONTIER, 'score += 4.0 * misses', 'score += 0.0 * misses'),
    ('earlier failures last', FRONTIER, 'score += 8.0 if item.key in self.unreliable else 0.0', 'pass'),
    ('fragment demotion', FRONTIER, 'templates = [path for path in self.known if path not in fragments]', 'templates = list(self.known)'),
    ('literal join', FRONTIER, 'for _ in range(4):  # "/deep/"', 'for _ in range(0):  # "/deep/"'),
    ('ambiguous constants', FRONTIER, 'for name, values in bound.items() if len(values) == 1}', 'for name, values in bound.items()}'),
    ('render after scripts', FRONTIER, 'if any(script in self.queue for script in scripts):', 'if False:'),
    ('render again only for new answers', FRONTIER, 'if wanted is None or any(item in self.responses for item in wanted):', 'if True:'),
    ('non-GET is never queued', FRONTIER, "if attempt['method'] in {'GET', 'HEAD'}:", 'if True:'),
    ('foreign actions dropped', FRONTIER, 'if self._origin(url) not in self.origins or len(self.actions) >= 200:', 'if False:'),
    ('interim heads skipped', FRONTIER, "if match.group(1).startswith('1'):", 'if False:'),
    ('canonical command quoting', FRONTIER, "return shlex.join(['curl', '-s', '-S', '-i', '-m', ROLES[role], url])", "return f'curl -s -S -i -m {ROLES[role]} {url}'"),
    ('program assets define starts', FRONTIER, 'if host_matches(host, asset[\'host\'])', 'if True'),
    ('start must be permitted', ENGINE, 'if not permitted:', 'if False:'),
    ('scope change stops mapping', ENGINE, 'if not hmac.compare_digest(str(context.get("scope_digest") or ""), state.scope_digest):', 'if False:'),
    ('receipt verification', ENGINE, 'await worker_jobs.verify_receipt(state.user_id, state.session_id, job_id,\n            snapshot["stdout"], snapshot["stderr"], snapshot["exit_code"])\n        target = next', 'target = next'),
    ('evidence bound to the run', ENGINE, 'if (proposal is None or proposal.session_id != state.session_id\n                    or command_digest(proposal.command) not in state.executed_command_hashes):', 'if False:'),
    ('only target failures continue', ENGINE, 'and state.last_exit_code in TARGET_FAILURE_EXITS):', 'and True):'),
    ('consecutive failure limit', ENGINE, 'MAX_CONSECUTIVE_TARGET_FAILURES = 5', 'MAX_CONSECUTIVE_TARGET_FAILURES = 10**6'),
    ('settled commands are not repeated', ENGINE, 'if command_digest(command_for(candidate.url)) in state.settled_command_hashes:', 'if False:'),
    ('replaced command is settled', ENGINE, 'for digest in {command_digest(proposed) if proposed else "", "" if success else executed}:', 'for digest in {"" if success else executed}:'),
    ('settled commands are persisted', ENGINE, '"settled_command_hashes": list(state.settled_command_hashes),', '"settled_command_hashes": [],'),
    ('program pacing', ENGINE, 'delay = max(delay, float(policy["rules"]["min_interval_seconds"]) + 0.25)', 'pass'),
    ('prior receipts expire', ENGINE, '>= time.time() - PRIOR_EVIDENCE_SECONDS', '>= 0'),
    ('prior observations must be HTTP', ENGINE, 'if name == "http_response" and runs.get(job_id) != state.run_id}', 'if True}'),
    ('history failure blocks', ENGINE, 'raise HTTPException(503, "Durable mapping evidence is unavailable") from None', 'return'),
    ('browser is opt-in', ENGINE, 'if settings.BROWSER_DISCOVERY_ENABLED and state.active', 'if state.active'),
    ('render budget', ENGINE, 'state.browser_renders = MAX_BROWSER_RENDERS\n', 'pass\n'),
    ('mapping needs no planner', ENGINE, 'if state.active and goal != MAPPING_GOAL:', 'if state.active:'),
    ('denied candidates are not sent', ENGINE, 'checked = validate_worker_command(command_for(candidate.url), scope)', 'from types import SimpleNamespace; checked = SimpleNamespace(command=command_for(candidate.url), tool="curl", risk="orange")'),
    ('renderer method allow-list', BROWSER, 'if (method not in METHODS or', 'if (False or'),
    ('renderer page binding', BROWSER, "or item.get('page') not in pages\n", '\n'),
    ('renderer field names only', BROWSER, 'if isinstance(name, str) and NAME.fullmatch(name)]', 'if isinstance(name, str)]'),
    ('no sandbox, no rendering', BROWSER, "if sys.platform != 'linux' or not bwrap:", 'if False:'),
    ('chain needs an explicit run budget', CAMPAIGN, 'and usage["runs_completed"] + 1 < validate_budget(row["budget"])["max_runs"]):', '):'),
    ('chain needs progress', CAMPAIGN, 'and int(status.get("successful_steps", 0) or 0) > 0\n', '\n'),
    ('chain only for mapping', CAMPAIGN, 'if (code == "step_budget_exhausted" and row.get("goal") == "web_mapping"', 'if (code == "step_budget_exhausted"'),
    ('chain resets run counters', CAMPAIGN, 'usage["last_steps"] = usage["last_successful_steps"] = usage["last_model_calls"] = 0', 'pass'),
    ('chain respects the window', CAMPAIGN, 'next_at = now if within_window(now, schedule) else next_window_open(now, schedule)\n        usage = clear', 'next_at = now\n        usage = clear'),
]
MUTATIONS += [
    ('role addresses are not people', INTERPRET, "bool(EMAIL.fullmatch(text)) and not ROLE_ADDRESS.match(text)", 'bool(EMAIL.fullmatch(text))'),
    ('a person needs a second kind', INTERPRET, "if 'email' in kinds and kinds & {'person name', 'phone', 'postal address', 'birth date'} or", "if 'email' in kinds or"),
    ('masked values', INTERPRET, 'if text and (PLACEHOLDER.search(text) or', 'if text and (False or'),
    ('records in a list stay separate', INTERPRET, 'if isinstance(value, dict) and depth < 4:\n            found |=', 'if isinstance(value, list) and depth < 4:\n            for v in value:\n                if isinstance(v, dict): found |= _record_kinds(v, depth + 1)\n        if isinstance(value, dict) and depth < 4:\n            found |='),
    ('success only', INTERPRET, 'if response.status == 200 and document is not None:', 'if document is not None:'),
    ('secrets only when served', INTERPRET, "    if response.status == 200:\n        secrets", "    if True:\n        secrets"),
    ('sample secrets', INTERPRET, 'if not PLACEHOLDER.search(match.group()) and len(set(match.group())) >= 8]', ']'),
    ('weak secret fields', INTERPRET, 'and len(entry) >= 8 and len(set(entry)) >= 6', 'and True'),
    ('code samples are documentation', INTERPRET, 'visible = body if response.status >= 500 else without_code_samples(body)', 'visible = body'),
    ('server errors keep their trace', INTERPRET, 'visible = body if response.status >= 500 else without_code_samples(body)', 'visible = without_code_samples(body)'),
    ('listing needs its parent link', INTERPRET, "and re.search(r'Parent Directory|href=\"\\.\\./\"', body, re.I):", 'and True:'),
    ('sign-in is not administration', INTERPRET, r"""and not re.search(r'type\s*=\s*["\']?password', body, re.I):""", 'and True:'),
    ('HttpOnly cookies', INTERPRET, "and 'httponly' not in lowered", 'and True'),
    ('cross-site tokens are not sessions', INTERPRET, 'and not NOT_SESSION_COOKIE.search(name)', 'and True'),
    ('expired cookies', INTERPRET, 'return bool(value) and not expired and', 'return bool(value) and'),
    ('credentials make cross-origin rules matter', INTERPRET, ".strip().lower() == 'true':", ".strip().lower() != 'never':"),
    ('sign-out links', INTERPRET, "and not SESSION_VERBS.search(shape + '/'):", 'and True:'),
    ('no receipt, no candidate', INTERPRET, 'if not jobs:\n            continue', 'if False:\n            continue'),
    ('candidate bound', INTERPRET, '[:MAX_CANDIDATES]', '[:]'),
    ('siblings strengthen', INTERPRET, 'confidence += 0.1', 'confidence += 0.0'),
    ('query values are dropped', FRONTIER, "label = path + ('?' + ','.join(sorted({pair.split('=', 1)[0] for pair in query.split('&') if pair})) if query else '')", "label = path + ('?' + query if query else '')"),
    ('response previews stay out of events', ENGINE, 'if state.goal == MAPPING_GOAL:\n                    # Pages may hold personal data', 'if False:\n                    # Pages may hold personal data'),
    ('supervisor gates candidates', ENGINE, 'if allowed:\n                    accepted.append', 'if True:\n                    accepted.append'),
    ('ledger failure is reported', ENGINE, 'state.candidate_record = {"status": "unavailable", "recorded": 0}', 'pass'),
    ('decided candidates stay decided', RESEARCH, "if existing is None or existing['state'] == 'OBSERVED':", 'if True:'),
    ('candidate identity', RESEARCH, "identity = f'{sid}:{scope_digest}:{item[\"category\"]}:{item[\"endpoint\"]}'", "identity = f'{sid}:{item[\"category\"]}:{item[\"endpoint\"]}'"),
]
MUTATIONS += [
    ('an outage is resumable', ENGINE, 'except httpx.TransportError as exc:\n            raise ReceiptsUnavailable(type(exc).__name__) from None', 'except httpx.TransportError:\n            raise'),
    ('an outage is not missing history', ENGINE, 'except ReceiptsUnavailable:\n                # An outage is not a missing receipt: continuing would request every page again.\n                state.frontier = None\n                raise\n', 'except ReceiptsUnavailable:\n                continue\n'),
    # Reintroduces the quadratic scan that a crafted 100 KB script turned into a 20 second stall.
    ('linear script extraction', FRONTIER, 'position = bisect_right(starts, match.start()) - 1  # spans are ordered and disjoint\n        if position >= 0 and match.start() < ends[position]:', 'if any(a <= match.start() < b for a, b in zip(starts, ends)):'),
    ('linear link header', FRONTIER, "re.findall(r'<([^<>\\s]{1,2000})>', value)", "re.findall(r'<([^>]+)>', value)"),
    ('bounded headers', FRONTIER, 'append(value.strip()[:MAX_HEADER])', 'append(value.strip())'),
    ('linear code-sample removal', INTERPRET, 'visible = body if response.status >= 500 else without_code_samples(body)', "visible = body if response.status >= 500 else re.sub(r'<(pre|code|samp|textarea|kbd)\\b[\\s\\S]*?</\\1>', ' ', body, flags=re.I)"),
    ('person-written commands are not anonymous', ENGINE, 'elif role == "map":\n                state.frontier.record', 'elif target:\n                state.frontier.record'),
    ('non-HTTP banners are target failures', ENGINE, 'frozenset({1, 7, 8, 16,', 'frozenset({7, 16,'),
    ('malformed history times', ENGINE, 'return float(value) if type(value) in (int, float) and math.isfinite(value) else 0.0', 'return float(value or 0)'),
    ('render input bound', ENGINE, 'if size > MAX_RENDER_CHARACTERS:', 'if False:'),
    ('ports that never speak HTTP', FRONTIER, 'ports = [port for port in ports if port not in OTHER_PORTS] or ports', 'ports = list(ports)'),
    ('silent origins get no seeds', FRONTIER, "if outcome == 'failed' and not any(", "if False and not any("),
    ('response bound', FRONTIER, 'if len(self.responses) >= 200 and page_key not in self.responses:', 'if False:'),
    ('repeat must reproduce the signal', INTERPRET, 'if category not in _signals(path, response):', 'if False:'),
    ('control must not show the signal', INTERPRET, "return ('generic_response' if generic else 'reproduced_with_control'), (job_id, control_job)", "return 'reproduced_with_control', (job_id, control_job)"),
    ('an open area is not a shell', INTERPRET, "generic = _same_page(response, answer) if category == 'administrative_interface' else signal", 'generic = signal'),
    ('a limited control proves nothing', INTERPRET, 'if answer is None or answer.status == 429 or answer.status >= 500:', 'if answer is None:'),
    ('an unavailable repeat proves nothing', INTERPRET, 'if response is None or response.status in {429, 502, 503, 504}:', 'if response is None:'),
    ('secrets are not requested again', INTERPRET, "CONFIRMABLE = frozenset({'anonymous_data_access',", "CONFIRMABLE = frozenset({'secret_exposure', 'anonymous_data_access',"),
    ('confirmation bound', INTERPRET, '_ranked(frontier)[:MAX_CONFIRMED]', '_ranked(frontier)'),
    ('ranking ignores outcomes', INTERPRET, 'result.append((-confidence, Candidate(', 'result.append((-(confidence if outcome not in REJECTED_OUTCOMES else 0), Candidate('),
    ('rejected outcomes lose confidence', INTERPRET, '0.1 if outcome in REJECTED_OUTCOMES else confidence', 'confidence'),
    ('control varies a query identifier', INTERPRET, "absent = absent_identifier(value) if name else None", "absent = None"),
    ('confirmation is not mapping', ENGINE, 'if role in {"repeat", "control"}:', 'if False:'),
    ('foreign confirmation receipts', FRONTIER, "if self._origin(url) in self.origins:\n            self.confirmations", "if True:\n            self.confirmations"),
    ('roles have distinct commands', FRONTIER, "ROLES = {'map': '10', 'repeat': '9', 'control': '8'}", "ROLES = {'map': '10', 'repeat': '10', 'control': '8'}"),
    ('unfinished confirmation is not complete', FRONTIER, 'return not self.queue and not self.pending', 'return not self.queue'),
    ('undecided candidates wait', ENGINE, 'if item["confirmation"] != "pending" and item', 'if item'),
    ('rejected candidates are not proposed', ENGINE, 'and item["confirmation"] not in REJECTED_OUTCOMES]', ']'),
    ('failed confirmation is settled', ENGINE, 'state.frontier.unconfirmable.add((role, url))  # it failed or the owner replaced it', 'pass'),
    ('confirmation obeys policy', ENGINE, 'checked = validate_worker_command(command_for(url, role), scope)', 'from types import SimpleNamespace; checked = SimpleNamespace(command=command_for(url, role), tool="curl", risk="orange")'),
    ('confirmation receipts are evidence', ENGINE, 'references = [canonical[job_id] for job_id in (*item["job_ids"], *item["confirmation_job_ids"])]', 'references = [canonical[job_id] for job_id in item["job_ids"]]'),
    ('earlier confirmations count', ENGINE, 'state.frontier.record_confirmation(role, target, job_id, parse_response(stdout))\n            state.frontier.prior_receipts', 'pass\n            state.frontier.prior_receipts'),
]
JOBS, WORKER, WORKER_STORE = 'memory/worker_jobs.py', 'worker/app.py', 'worker/store.py'
MUTATIONS += [  # Outage recovery: what must be saved, settled, left alone or refused.
    ('final state is retained', ENGINE, '            except Exception:  # noqa: BLE001 - keep the end of the run until storage returns.\n                self._retain_final(state)', '            except ZeroDivisionError:\n                pass'),
    ('a start settles the old run', ENGINE, 'await self._settle_final(session_id)\n        if goal == MAPPING_GOAL:', 'if goal == MAPPING_GOAL:'),
    ('a restore settles the old run', ENGINE, 'await self._settle_final(session_id)\n            try:\n                claimed', 'try:\n                claimed'),
    ('the saver keeps trying', ENGINE, 'while self._unsaved.get(state.session_id, (None,))[0] is state:', 'for _ in range(1):'),
    ('another writer wins', ENGINE, 'pass  # Another writer already reconciled or replaced this run; its record stands.', 'raise'),
    ('the end is announced when durable', ENGINE, 'self._deliver(state, state.activity_log[-1])', 'pass'),
    ('shutdown stops savers', ENGINE, '*(saving for _, saving in self._unsaved.values())]', ']'),
    ('an unrecorded request stays uncertain', ENGINE, 'if uncertain:', 'if False:'),
    ('a recorded request is not uncertain', ENGINE, 'and state.last_action_id not in state.evidence_job_ids', 'and True'),
    ('the owner stop outlives an outage', ENGINE, 'if state.stop_requested and not state.pause_requested:\n            state.reason_code = "cancelled"', 'if False:\n            state.reason_code = "cancelled"'),
    ('a pause is not a stop', ENGINE, 'if state.stop_requested and not state.pause_requested:\n            state.reason_code = "cancelled"', 'if state.stop_requested:\n            state.reason_code = "cancelled"'),
    ('a decided stop keeps its reason', ENGINE, 'if state.run_state in TERMINAL and state.reason_code:\n            return\n        uncertain', 'uncertain'),
    ('only outages are outages', ENGINE, 'return isinstance(exc, direct)', 'return True'),
    ('a broken protocol is an outage', ENGINE, 'InterfaceError, InternalClientError, OperatorInterventionError, PostgresConnectionError)\n    if', 'InterfaceError, OperatorInterventionError, PostgresConnectionError)\n    if'),
    ('a wrapped shutdown is an outage', ENGINE, 'or isinstance(getattr(exc.orig, "__cause__", None), direct))', ')'),
    ('an invalidated connection is an outage', ENGINE, 'bool(exc.connection_invalidated or ', 'bool('),
    ('unknown outcomes are rechecked', JOBS, "if job['state'] not in {'unknown', 'cancel_requested'} and not orphaned:", 'if True:'),
    ('live jobs are left alone', JOBS, "if job['state'] not in {'unknown', 'cancel_requested'} and not orphaned:", 'if False:'),
    ('orphans wait for their grace', JOBS, 'ORPHAN_GRACE_SECONDS = 60', 'ORPHAN_GRACE_SECONDS = 0'),
    ('other workers are not asked', JOBS, "if job['endpoint'] != settings.KALI_AGENT_URL or job.get('protocol') == 'legacy-execute':\n                continue", 'if False:\n                continue'),
    ('nothing is written while the worker is away', JOBS, 'await self.client.capabilities()  # While the worker is away this raises before any write.', 'pass'),
    ('a job never sent needs no worker', JOBS, "if job['state'] != 'prepared':\n                await", 'if True:\n                await'),
    ('an open job is counted', JOBS, "remaining += current['state'] not in TERMINAL", 'pass'),
    ('marks made meanwhile are kept', JOBS, 'self.recheck = await self.reconcile() > 0 or self.recheck', 'self.recheck = await self.reconcile() > 0'),
    ('the loop survives failures', JOBS, "self.recheck = True\n                log.warning('worker_reconciliation_pending'", "raise\n                log.warning('worker_reconciliation_pending'"),
    ('the loop rests', JOBS, 'if not self.recheck:\n                continue', 'if False:\n                continue'),
    ('a failed request asks for a recheck', JOBS, 'except BaseException:\n            self.recheck = True\n            raise', 'except BaseException:\n            raise'),
    ('only undispatched jobs are certain', JOBS, "if undispatched and current['state'] == 'cancelled':\n                # A prepared", "if True:\n                # A prepared"),
    ('a refused check is certain', JOBS, "if undispatched and current['state'] == 'cancelled' and exc.response.status_code in {502, 503, 504}:", 'if False:'),
    ('programs still stop on overload', JOBS, "if exc.response.status_code in {429, 503} and job['scope'].get('program_policy'):\n                await self.store.update(job_id, {'overloaded': True})\n            if undispatched", 'if undispatched'),
    ('a lost lock stops the worker', WORKER, "if getattr(app.state.service.store, 'lost', False):", 'if False:'),
    ('only a lost lock stops the worker', WORKER, "if getattr(app.state.service.store, 'lost', False):", 'if True:'),
    ('an invalidated lock is lost', WORKER_STORE, 'or self.owner.closed or self.owner.invalidated', 'or self.owner.closed'),
    ('a closed lock is lost', WORKER_STORE, 'or self.owner.closed or self.owner.invalidated', 'or self.owner.invalidated'),
]
TESTS = ['tests.test_outage_recovery', 'tests.test_worker_ownership', 'tests.test_candidate_confirmation', 'tests.test_investigation_frontier', 'tests.test_web_mapping', 'tests.test_mapping_campaigns', 'tests.test_receipt_interpretation']
HOOK = '''
import importlib.machinery as m, sys, unittest
path, old, new = sys.argv[1:4]
original = m.SourceFileLoader.get_data
def get_data(self, name):
    data = original(self, name)
    if str(name).endswith(path):
        text = data.decode()
        assert text.count(old) == 1, ("mutation target", text.count(old))
        data = text.replace(old, new).encode()
    return data
m.SourceFileLoader.get_data = get_data
unittest.main(module=None, argv=["x", "-q", "-f", *sys.argv[4:]])
'''


def run(item):
    name, path, old, new = item
    with tempfile.TemporaryDirectory() as cache:
        env = {**os.environ, 'PYTHONPYCACHEPREFIX': cache, 'PYTHONDONTWRITEBYTECODE': '1'}
        try:
            done = subprocess.run([sys.executable, '-c', HOOK, path, old, new, *TESTS], env=env, capture_output=True, text=True, timeout=240)
        except subprocess.TimeoutExpired:
            return name, 'detected (timeout)'
    if 'mutation target' in done.stderr:
        return name, 'INVALID MUTATION'
    if done.returncode == 0:
        return name, 'SURVIVED'
    return name, 'detected' if 'FAILED' in done.stderr else 'BROKEN: ' + done.stderr.strip().splitlines()[-1][:120]


if __name__ == '__main__':
    wanted = sys.argv[1:]
    chosen = [item for item in MUTATIONS if not wanted or any(word in item[0] for word in wanted)]
    with ThreadPoolExecutor(6) as pool:
        results = list(pool.map(run, chosen))
    for name, outcome in results:
        if outcome != 'detected':
            print(f'{outcome:<20} {name}')
    print(f"{sum(o.startswith('detected') for _, o in results)}/{len(results)} detected")
    raise SystemExit(any(not outcome.startswith('detected') for _, outcome in results))
