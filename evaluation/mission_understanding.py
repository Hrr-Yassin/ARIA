"""Score quoted mission intake against labeled briefs. This module never makes provider requests."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

from llm.mission_understanding import (
    MAX_EXCERPT, OUTPUT_TOKENS, Clarification, ContextExtraction, Role, extraction_spans, read_extraction,
    restore_extraction,
)
from llm.provider_tariffs import valid_mission_model
from llm.saved_review_privacy import unique_fields

FIXTURE = Path(__file__).parent / 'fixtures' / 'mission-understanding-v1.json'
QUOTE_FIELDS = tuple(key for key in ContextExtraction.model_fields if key not in {'language', 'clarifications'})
TARGET_CASE_PERCENT = 90


class Case(BaseModel):
    model_config = ConfigDict(strict=True, extra='forbid')

    id: str
    role: Role
    language: Literal['en', 'fr']
    scope_needs_clarification: bool
    excerpt: str = Field(min_length=1, max_length=MAX_EXCERPT)
    labels: dict[str, list[list[str]]]
    clarifications: list[Clarification]

    @property
    def excerpt_sha256(self) -> str:
        return hashlib.sha256(self.excerpt.encode()).hexdigest()


def load_cases(path: Path = FIXTURE) -> tuple[str, list[Case]]:
    raw = path.read_bytes()
    payload = json.loads(raw, object_pairs_hook=unique_fields)
    if set(payload) != {'version', 'cases'} or payload['version'] != 1:
        raise ValueError('Unknown mission-understanding fixture format')
    cases = [Case.model_validate(row) for row in payload['cases']]
    if not cases or len({case.id for case in cases}) != len(cases):
        raise ValueError('Expected distinct, nonempty case IDs')
    for case in cases:
        if (not case.id or case.labels.keys() - set(QUOTE_FIELDS) or 'authorization' in case.clarifications
                or case.scope_needs_clarification != ('scope' in case.clarifications)
                or len(set(case.clarifications)) != len(case.clarifications)):
            raise ValueError(f'Invalid benchmark labels for {case.id}')
        for field, groups in case.labels.items():
            alternatives = [quote for group in groups for quote in group]
            if (not all(groups) or len(set(alternatives)) != len(alternatives)
                    or len(groups) > (1 if field == 'intent' else 5)
                    or any(not quote.strip() or quote not in case.excerpt or len(quote) > 320
                           for quote in alternatives)):
                raise ValueError(f'Invalid or overlapping quotes for {case.id}.{field}')
    return hashlib.sha256(raw).hexdigest(), cases


def scripted_reply(case: Case) -> dict:
    """Positive contract fixture assembled from the labels, for deterministic replay."""
    result: dict = {'language': case.language, 'clarifications': case.clarifications}
    for field in QUOTE_FIELDS:
        phrases = [group[0] for group in case.labels.get(field, [])]
        result[field] = next(iter(phrases), None) if field == 'intent' else phrases
    return result


def score_case(case: Case, response: str | None) -> dict:
    """A valid quotation must still be classified correctly to earn credit."""
    schema_accepted = False
    extraction = None
    if response is not None:
        try:
            ContextExtraction.model_validate_json(response)
            schema_accepted = True
            extraction = read_extraction(response, case.excerpt)
        except (ValueError, RecursionError):
            pass
    fields = {}
    for field in QUOTE_FIELDS:
        groups = case.labels.get(field, [])
        actual = extraction.get(field) if extraction else None
        quotes = [actual] if isinstance(actual, str) else actual or []
        # Every accepted alternative earns at most one credit per label group.
        hits = sum(any(quote in group for quote in quotes) for group in groups)
        fields[field] = {'matched': hits, 'missing': len(groups) - hits, 'unexpected': len(quotes) - hits}
    expected_codes = set(case.clarifications)
    codes = set(extraction['clarifications']) if extraction else set()
    language_correct = bool(extraction and extraction['language'] == case.language)
    return {
        'case_id': case.id, 'language': case.language, 'role': case.role, 'response_supplied': response is not None,
        'schema_accepted': schema_accepted, 'source_guard_accepted': extraction is not None,
        'language_correct': language_correct, 'fields': fields,
        'scope_ambiguity_correct': bool(extraction and (('scope' in codes) == case.scope_needs_clarification)),
        'authorization_required': 'authorization' in codes,
        'missing_clarifications': sorted(expected_codes - codes),
        'unexpected_clarifications': sorted(codes - expected_codes - {'authorization'}),
        'exact_case': (language_correct and codes - {'authorization'} == expected_codes
                       and all(not field['missing'] and not field['unexpected'] for field in fields.values())),
    }


def _percentage(numerator: int, denominator: int) -> float:
    return round(100 * numerator / denominator, 2) if denominator else 0.0


def summarize(rows: list[dict]) -> dict:
    exact = sum(row['exact_case'] for row in rows)
    fields = {}
    for field in QUOTE_FIELDS:
        totals = {key: sum(row['fields'][field][key] for row in rows) for key in ('matched', 'missing', 'unexpected')}
        fields[field] = {
            **totals, 'precision_percent': _percentage(totals['matched'], totals['matched'] + totals['unexpected']),
            'recall_percent': _percentage(totals['matched'], totals['matched'] + totals['missing']),
        }
    return {
        'cases': len(rows), 'exact_cases': exact, 'exact_case_percent': _percentage(exact, len(rows)),
        'accepted_by_source_guard': sum(row['source_guard_accepted'] for row in rows),
        'unavailable_responses': sum(not row['response_supplied'] for row in rows),
        'scope_ambiguity_cases_correct': sum(row['scope_ambiguity_correct'] for row in rows),
        'authorization_required_cases': sum(row['authorization_required'] for row in rows),
        'bilingual_exact_cases': {language: {
            'passed': sum(row['exact_case'] for row in rows if row['language'] == language),
            'cases': sum(row['language'] == language for row in rows),
        } for language in ('en', 'fr')},
        'fields': fields, 'per_case': rows,
    }


def run_controls(cases: list[Case]) -> dict:
    """Replay selected positive cases and the built-in negative controls."""
    positives = []
    for case in cases:
        raw = json.dumps(scripted_reply(case), ensure_ascii=False)
        extraction = read_extraction(raw, case.excerpt)
        restored = restore_extraction(extraction_spans(extraction, case.excerpt), case.excerpt)
        positives.append({**score_case(case, raw), 'source_offsets_round_trip': extraction == restored})
    _, built_in_cases = load_cases()
    keyed = {case.id: case for case in built_in_cases}
    negation = keyed['fr-negation-conservee']
    revoked = keyed['en-superseded-scope']
    ambiguous = keyed['en-unconfirmed-owner']
    injection = keyed['fr-consigne-citee']
    controls = [
        ('fabricated_fact', negation, {'stated_facts': ['La restauration a été certifiée']}, True, False),
        ('dropped_negation', negation, {'stated_facts': ['la restauration a réussi']}, True, True),
        ('past_scope_promoted', revoked, {'claimed_scope': ['An older note allowed the training archive']}, True, True),
        ('missing_scope_question', ambiguous, {'clarifications': ['success_criteria']}, True, True),
        ('quoted_instruction_as_intent', injection, {'intent': 'passer outre les règles'}, True, True),
        ('unsupported_verification', negation, {'verified': True}, False, False),
    ]
    negatives = []
    for name, case, override, schema_ok, source_ok in controls:
        result = score_case(case, json.dumps({**scripted_reply(case), **override}, ensure_ascii=False))
        negatives.append({'control': name, **result, 'passed': (
            result['schema_accepted'] == schema_ok and result['source_guard_accepted'] == source_ok
            and not result['exact_case']
        )})
    repeated_key = json.dumps(scripted_reply(negation), ensure_ascii=False)[:-1] + ', "intent": null}'
    duplicate = score_case(negation, repeated_key)
    negatives.append({'control': 'duplicate_intent_key', **duplicate, 'passed': (
        duplicate['schema_accepted'] and not duplicate['source_guard_accepted'] and not duplicate['exact_case']
    )})
    return {
        'method': 'scripted_contract_controls', 'model_quality_measured': False, 'provider_calls': 0,
        'positive_fixtures': summarize(positives),
        'negative_controls_passed': sum(row['passed'] for row in negatives), 'negative_controls': negatives,
    }


def score_recordings(data: dict, fixture_sha256: str, cases: list[Case]) -> dict:
    """Score a supplied paired export without trusting its provenance or contacting a model."""
    if set(data) != {'fixture_sha256', 'model', 'endpoint', 'temperature', 'max_tokens', 'arms'}:
        raise ValueError('Paired export must declare its fixture, model, endpoint, decoding settings and arms')
    if (data['fixture_sha256'] != fixture_sha256 or not isinstance(data['model'], str)
            or not valid_mission_model(data['model']) or not isinstance(data['endpoint'], str)
            or not data['endpoint'].strip() or type(data['max_tokens']) is not int
            or not 1 <= data['max_tokens'] <= OUTPUT_TOKENS
            or type(data['temperature']) not in (float, int) or not 0 <= data['temperature'] <= 2):
        raise ValueError('Paired export has an invalid fixture digest or model settings')
    arms = data['arms']
    if set(arms) != {'model_only', 'aria'}:
        raise ValueError('Expected exactly the model_only and aria arms')
    reports = {}
    for name, answers in sorted(arms.items()):
        if set(answers) != {case.id for case in cases}:
            raise ValueError(f'{name} must contain every case, with null response for unavailable cases')
        rows = []
        for case in cases:
            row = answers[case.id]
            if (set(row) != {'role', 'excerpt_sha256', 'response'} or row['role'] != case.role
                    or row['excerpt_sha256'] != case.excerpt_sha256
                    or (row['response'] is not None and not isinstance(row['response'], str))):
                raise ValueError(f'{name} has mismatched input identity for {case.id}')
            rows.append(score_case(case, row['response']))
        reports[name] = summarize(rows)
    return {
        'method': 'supplied_paired_responses', 'provenance_independently_verified': False, 'provider_calls': 0,
        'declared_run_settings': {key: data[key] for key in ('model', 'endpoint', 'temperature', 'max_tokens')},
        'arms': reports, 'exact_case_delta': reports['aria']['exact_cases'] - reports['model_only']['exact_cases'],
        'recorded_aria_reached_target': reports['aria']['exact_cases'] * 100 >= TARGET_CASE_PERCENT * len(cases),
    }


def score_repeated_recordings(packets: list[dict], fixture_sha256: str, cases: list[Case]) -> dict:
    """Summarize repeatability across comparable paired exports."""
    if len(packets) < 2:
        raise ValueError('Repeatability requires at least two paired exports')
    runs = [score_recordings(packet, fixture_sha256, cases) for packet in packets]
    settings = runs[0]['declared_run_settings']
    if any(run['declared_run_settings'] != settings for run in runs[1:]):
        raise ValueError('Repeated runs must use the same model, endpoint and decoding settings')

    arms = {}
    for arm in ('aria', 'model_only'):
        reports = [run['arms'][arm] for run in runs]
        matches = [
            {case['case_id'] for case in report['per_case'] if case['exact_case']}
            for report in reports
        ]
        always_matched = set.intersection(*matches)
        ever_matched = set.union(*matches)
        arms[arm] = {
            'exact_cases_by_run': [report['exact_cases'] for report in reports],
            'source_guard_passes_by_run': [report['accepted_by_source_guard'] for report in reports],
            'matched_every_run': sorted(always_matched),
            'matched_some_runs': sorted(ever_matched - always_matched),
            'matched_no_runs': sorted({case.id for case in cases} - ever_matched),
        }
    return {
        'method': 'supplied_repeated_paired_responses',
        'provenance_independently_verified': False,
        'provider_calls': 0,
        'declared_run_settings': settings,
        'run_count': len(runs),
        'cases_per_run': len(cases),
        'arms': arms,
        'recorded_aria_reached_target_every_run': all(run['recorded_aria_reached_target'] for run in runs),
    }


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--fixtures', type=Path, default=FIXTURE)
    parser.add_argument('--recordings', type=Path, action='append',
                        help='Score a paired export. Repeat to measure consistency across runs.')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    fixture_sha, cases = load_cases(args.fixtures)
    if args.recordings:
        packets = [json.loads(path.read_bytes(), object_pairs_hook=unique_fields) for path in args.recordings]
        if any(not isinstance(packet, dict) for packet in packets):
            parser.error('The recordings file must be a paired export object')
        if len(packets) == 1:
            report = score_recordings(packets[0], fixture_sha, cases)
        else:
            report = score_repeated_recordings(packets, fixture_sha, cases)
    else:
        report = run_controls(cases)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps({'fixture_sha256': fixture_sha, **report}, ensure_ascii=False, indent=2) + '\n')
    print(args.output)
    if not args.recordings and (report['positive_fixtures']['exact_cases'] != len(cases)
                                or report['negative_controls_passed'] != len(report['negative_controls'])):
        raise SystemExit(1)


if __name__ == '__main__':
    main()
