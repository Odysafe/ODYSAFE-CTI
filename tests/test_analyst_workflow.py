"""Browser regressions. Set CTI_TEST_URL and WEBDRIVER_URL to an isolated app
with the Enterprise catalogue installed and a running Firefox geckodriver."""
import json
import os
import time
import unittest
from urllib.request import Request, urlopen


@unittest.skipUnless(os.getenv('CTI_TEST_URL') and os.getenv('WEBDRIVER_URL'),
                     'Requires an isolated CTI instance and geckodriver')
class AnalystWorkflow(unittest.TestCase):
    @classmethod
    def request(cls, method, path, body=None):
        data = json.dumps(body).encode() if body is not None else None
        request = Request(os.environ['WEBDRIVER_URL'] + path, data=data, method=method,
                          headers={'Content-Type': 'application/json'})
        with urlopen(request, timeout=90) as response:
            return json.load(response)['value']

    @classmethod
    def setUpClass(cls):
        session = cls.request('POST', '/session', {'capabilities': {'alwaysMatch': {
            'acceptInsecureCerts': True, 'moz:firefoxOptions': {'args': ['-headless']}
        }}})
        cls.session = '/session/' + session['sessionId']
        cls.addClassCleanup(cls.request, 'DELETE', cls.session)

    def visit(self, path):
        self.request('POST', self.session + '/url', {'url': os.environ['CTI_TEST_URL'] + path})

    def js(self, script, *args):
        return self.request('POST', self.session + '/execute/sync', {'script': script, 'args': args})

    def until(self, script, *args):
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            value = self.js(script, *args)
            if value:
                return value
            time.sleep(.15)
        self.fail(f'Timed out waiting for {script}')

    def test_publication_review(self):
        self.visit('/flash-report/')
        self.js("document.querySelector('#tlp-selector [data-value=RED]').click()")
        for verified in (False, True, False):
            self.js("""
                const box = document.querySelector('#share_recipients_verified');
                if (box.checked !== arguments[0]) box.click();
                document.querySelector('[onclick="runQualityCheck()"]').click();
            """, verified)
            self.assertEqual(self.js("return document.querySelector('#quality-recipients').hidden"), verified)
            message = self.js("return document.querySelector('#quality-results').textContent")
            self.assertEqual('named recipients to be verified' in message, not verified)
            badge = self.js("return document.querySelector('#block-13 .section-status').textContent")
            self.assertEqual('verify named recipients' in badge, not verified)
            if verified:
                self.js("document.querySelector('#quality-dialog [onclick]').click()")
            else:
                self.js("document.querySelector('#quality-recipients').click()")
                self.assertEqual(self.js('return document.activeElement.id'), 'share_recipients_verified')

    def test_historical_impact(self):
        self.visit('/flash-report/')
        self.js("""
            localStorage.setItem('flint_draft', JSON.stringify({
                impact_integrity: 'None', incident_type: 'Phishing / Account Takeover'
            }));
            document.querySelector('[onclick="loadDraft()"]').click();
        """)
        values = self.js("""
            return ['impact_confidentiality', 'impact_integrity', 'observed_impact', 'incident_type']
                .map(id => document.getElementById(id).value);
        """)
        self.assertEqual(values, ['Not assessed', 'None', '', 'Phishing / Account Takeover'])
        self.js("localStorage.removeItem('flint_draft')")

    def test_unmatched_query(self):
        self.visit('/cti-resources/mitre-attack')
        self.js("""
            document.querySelector('#tab-search').click();
            document.querySelector('#id-search-input').value = 'QA-unmatched-65620';
            document.querySelector('.id-search-row button').click();
        """)
        self.until("return document.querySelector('#search-results').textContent === 'No results in this catalogue.'")

    def test_matrix_and_search_open_same_detail(self):
        self.visit('/cti-resources/mitre-attack')
        for technique in ('T1192', 'T1566.002'):
            self.js("""
                const id = arguments[0];
                const sub = document.querySelector('.subtech-cell [href*="id=' + id + '&"]');
                const cell = document.querySelector('.matrix-tech[data-tid="' + id + '"]');
                document.querySelector('#tab-matrix').click();
                if (sub) {
                    const parent = sub.closest('.matrix-tech');
                    if (!sub.offsetHeight) parent.click();
                    sub.closest('.subtech-cell').click();
                } else cell.querySelector('.tech-detail-btn').click();
            """, technique)
            self.until("return document.querySelector('#tech-modal-body .modal-tid')?.textContent === arguments[0]", technique)
            for query in ('Spearphishing Link', '  ' + technique.lower() + '  '):
                self.js("""
                    document.querySelector('.modal-close-btn').click();
                    document.querySelector('#tab-search').click();
                    document.querySelector('#id-search-input').value = arguments[0];
                    document.querySelector('.id-search-row button').click();
                """, query)
                self.until("""
                    const hit = [...document.querySelectorAll('#search-results li')].find(
                        el => el.querySelector('strong')?.textContent === arguments[0]);
                    if (hit) hit.click();
                    return !!hit;
                """, technique)
                self.until("return document.querySelector('#tech-modal-body .modal-tid')?.textContent === arguments[0]", technique)
            detail = self.js("return document.querySelector('#tech-modal-body').textContent")
            self.assertIn('observation', detail)
            if technique == 'T1192':
                self.assertIn('Revoked', detail)
                self.assertIn('Successor: T1566.002', detail)
            self.js("document.querySelector('#tech-modal-body .modal-close-btn').click()")


if __name__ == '__main__':
    unittest.main()
