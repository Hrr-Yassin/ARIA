"""Private document binding and presentation boundaries."""
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock
from uuid import uuid4

from fastapi import HTTPException
from pydantic import ValidationError

from memory.mission_documents import (MAX_DOCUMENT_BYTES, MAX_PASSAGE_RESULTS, DocumentInput, document_details,
                                      document_preview, resolve_passage, retain_document, search_passages)
from tests.support import OfflineCase


class MissionDocumentsTest(OfflineCase):
    def document(self, **changes):
        return DocumentInput(**{'request_id': uuid4(), 'expected_revision': 0, 'name': 'pièce.txt',
                               'language': 'fr', 'text': 'Une pièce sauvegardée.\npassword=demo-secret\n',
                               **changes})

    def test_submission_limits_are_in_utf8_bytes(self):
        self.assertEqual(self.document(text='é' * (MAX_DOCUMENT_BYTES // 2)).language, 'fr')
        for fields in ({'text': 'é' * (MAX_DOCUMENT_BYTES // 2 + 1)}, {'text': 'malformed\x00text'},
                       {'text': '\n\t'}, {'name': '../pièce.txt'}, {'name': 'pièce.html'}, {'language': 'de'}):
            with self.subTest(fields=tuple(fields)), self.assertRaises(ValidationError):
                self.document(**fields)

    async def test_preview_checks_identity_and_redacts_before_rendering(self):
        body = self.document()
        details = document_details('case-a', body)
        db = SimpleNamespace(add=MagicMock(), scalar=AsyncMock())
        retain_document(db, 'case-a', 'owner', details, body.text)
        record = db.add.call_args.args[0]
        self.assertNotIn('demo-secret', str(record.metadata_))
        db.scalar.return_value = record.metadata_
        preview = await document_preview(db, 'case-a', 'owner', details)
        self.assertEqual(preview['document'], details)
        self.assertIn('[REDACTED]', preview['preview'])
        self.assertNotIn('demo-secret', preview['preview'])
        for mission, descriptor in (('case-b', details), ('case-a', {**details, 'name': 'different.txt'})):
            with self.assertRaises(HTTPException) as blocked:
                await document_preview(db, mission, 'owner', descriptor)
            self.assertEqual(blocked.exception.status_code, 409)

    def test_search_cites_exact_redacted_location_beyond_preview(self):
        source = ('A note with another subject.\n' * 240) + ('x ' * 270) + 'La reprise a été vérifiée en décembre.'
        results = search_passages(source, 'document', 'DECEMBRE verifiee')
        match, = results['passages']
        self.assertEqual((match['line'], match['column']), (241, 481))
        reference = {key: value for key, value in match.items() if key != 'text'}
        self.assertEqual(resolve_passage(source, reference), match)
        with self.assertRaises(HTTPException) as mismatch:
            resolve_passage(source.replace('reprise', 'preuve'), reference)
        self.assertEqual(mismatch.exception.status_code, 409)
        bounded = search_passages('Décembre\n' * 30, 'document', 'decembre')
        self.assertTrue(bounded['truncated'])
        self.assertEqual(len(bounded['passages']), MAX_PASSAGE_RESULTS)

    def test_passage_review_keeps_bounded_surrounding_text(self):
        source = 'Separate report\n' + 'é' * 470 + 'Source says that a restore succeeded.' + '\nUnrelated follow-up'
        match, = search_passages(source, 'document', 'restore succeeded')['passages']
        reference = {key: value for key, value in match.items() if key != 'text'}
        self.assertEqual((reference['line'], reference['column']), (2, 481))
        self.assertEqual(resolve_passage(source, reference), match)
        viewed = resolve_passage(source, reference, include_context=True)
        self.assertEqual(len(viewed['before']), 320)
        self.assertTrue(viewed['before'].endswith('Source say'))
        self.assertEqual(viewed['text'], 's that a restore succeeded.')
        self.assertEqual(viewed['after'], '\nUnrelated follow-up')
