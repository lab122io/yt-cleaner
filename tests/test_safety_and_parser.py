"""Offline security-contract and parser checks; no Flask installation required."""
import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch,Mock
import json
from youtube_utils import parse_video_id
import thiojoe_engine

class SafetyTests(unittest.TestCase):
    def test_youtube_links(self):
        value='dQw4w9WgXcQ'
        self.assertEqual(parse_video_id(value),value)
        self.assertEqual(parse_video_id('https://www.youtube.com/watch?v='+value),value)
        self.assertEqual(parse_video_id('https://youtu.be/'+value),value)
        self.assertEqual(parse_video_id('https://youtube.com/shorts/'+value),value)
    def test_reject_untrusted_urls(self):
        for value in ['https://evil.example/watch?v=dQw4w9WgXcQ',
                      'http://localhost:5000/watch?v=dQw4w9WgXcQ',
                      'javascript:alert(1)',
                      'https://www.youtube.com.evil.com/watch?v=dQw4w9WgXcQ',
                      'file:///etc/passwd', 'not-a-valid-video-id']:
            self.assertEqual(parse_video_id(value),'',value)
    def test_missing_original_source_fails_closed(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(thiojoe_engine.EngineError):thiojoe_engine.source_folder(tmp)
    def test_isolated_filter_worker_scrubs_secrets(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for fname in ['YTSpammerPurge.py','Scripts/operations.py','Scripts/prepare_modes.py',
                          'Scripts/filter_variables.py','assets/rootZoneDomainList.txt']:
                file=root/fname; file.parent.mkdir(exist_ok=True); file.write_text('')
            fake=Mock(returncode=0,stdout=json.dumps({'ok':True,'rows':[]}))
            with patch.dict(os.environ,{'GOOGLE_CLIENT_SECRET':'must-not-leak','FLASK_SECRET_KEY':'must-not-leak',
                                       'TOKEN_ENCRYPTION_KEY':'must-not-leak'}), patch('subprocess.run',return_value=fake) as run:
                self.assertEqual(thiojoe_engine.evaluate_comments(str(root),[],owner_id='owner',owner_name='owner'),[])
                env=run.call_args.kwargs['env']
                self.assertNotIn('GOOGLE_CLIENT_SECRET',env)
                self.assertNotIn('TOKEN_ENCRYPTION_KEY',env)
                self.assertNotIn('FLASK_SECRET_KEY',env)
    def test_worker_timeout_fail_closed(self):
        from subprocess import TimeoutExpired
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            for fname in ['YTSpammerPurge.py','Scripts/operations.py','Scripts/prepare_modes.py',
                          'Scripts/filter_variables.py','assets/rootZoneDomainList.txt']:
                file=root/fname;file.parent.mkdir(exist_ok=True);file.write_text('')
            with patch('subprocess.run',side_effect=TimeoutExpired('worker',1)):
                with self.assertRaises(thiojoe_engine.EngineError):
                    thiojoe_engine.evaluate_comments(str(root),[],owner_id='owner',owner_name='owner')

if __name__=='__main__':unittest.main(verbosity=2)
