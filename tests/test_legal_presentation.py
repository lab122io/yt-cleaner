"""Offline verification of the discreet but accessible legal disclosures.

This intentionally avoids importing the Flask app and making Google/YouTube calls.
"""
import unittest
from pathlib import Path

import jinja2

ROOT = Path(__file__).resolve().parents[1]


class LegalPresentationTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.env = jinja2.Environment(loader=jinja2.FileSystemLoader(str(ROOT / 'templates')))
        cls.render_context = dict(
            url_for=lambda route, **kw: '/static/' + kw['filename'] if route == 'static' else '/' + route,
            csrf_token=lambda: 'safe-offline-test',
            get_flashed_messages=lambda with_categories: [],
            engine_state=(True, 'configured'), has_google=True,
            release_mode='local', account=None, channel=None,
            scan_info=None, queue_status=None, selected_options={},
            results=[], flagged_count=0, trusted_authors=[],
            demo=False, max_comments=200, scan_pause=None,
            support_email='support@example.invalid', domain='http://localhost:5000',
        )

    def test_public_footer_is_discreet_and_legal_link_works(self):
        html = self.env.get_template('index.html').render(**self.render_context)
        self.assertIn('Open-source notices', html)
        self.assertIn('/open_source_licenses', html)
        self.assertNotIn('ORIGINAL THIOJOE FILTERING', html)
        self.assertNotIn('Source ↗</a>', html)
        for text in ('NORMAL', 'ADVANCED', 'PRO'):
            self.assertIn(text, html)
        template_source = (ROOT / 'templates/index.html').read_text(encoding='utf-8')
        self.assertIn('Hold selected', template_source)
        self.assertIn('Trust author', template_source)

    def test_license_page_is_renderable_and_accessible(self):
        html = self.env.get_template('licenses.html').render(**self.render_context)
        self.assertIn('Open-source', html)
        self.assertIn('YT-Spammer-Purge', html)
        self.assertIn('Nathan Woodger', html)
        self.assertIn('Unicode', html)
        self.assertIn('GPL-3.0 full text', html)
        self.assertIn('/gpl_license_text', html)
        self.assertIn('/third_party_notices', html)
        self.assertIn('without warranty', html)

    def test_privacy_and_terms_contain_external_policy_links(self):
        for fname in ('privacy.html', 'terms.html'):
            html = self.env.get_template(fname).render(**self.render_context)
            self.assertIn('https://www.youtube.com/t/terms', html, fname)
            self.assertIn('https://policies.google.com/privacy', html, fname)
            self.assertIn('/open_source_licenses', html, fname)

    def test_license_files_present_and_backend_preserved(self):
        self.assertTrue((ROOT / 'LICENSES/GPL-3.0.txt').exists())
        for fname in ('MIT-Confusables-Nathan-Woodger.txt',
                      'MIT-Spam-Lists-ThioJoe.txt',
                      'MIT-YouTube-Comment-Downloader-Egbert-Bouman.txt'):
            self.assertIn('Permission is hereby granted', (ROOT / 'LICENSES' / fname).read_text())
        app = (ROOT / 'app.py').read_text()
        for route in ("@app.get('/open-source-licenses')",
                      "@app.get('/open-source-licenses/notices.txt')",
                      "@app.get('/open-source-licenses/gpl-3.0.txt')"):
            self.assertIn(route, app)
        for preserved in ("@app.post('/allowlist')", '@app.post("/hold")',
                          "@app.post('/channel/process-one')", '@app.get("/auth/login")' ):
            self.assertIn(preserved, app)


if __name__ == '__main__':
    unittest.main()
