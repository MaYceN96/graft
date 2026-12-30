"""End-to-end mock rehearsal tests for the dual-domain concurrent showcase."""
from pathlib import Path
import tempfile
import unittest

from contractdemo.showcase_fixtures import (
    CODE_V1_DEFECTIVE,
    CODE_V2_FIXED,
    DOC_V1_DEFECTIVE,
    DOC_V2_FIXED,
    review_code_content,
    review_doc_content,
    run_code_unit_tests,
)
from contractdemo.showcase_runner import run_showcase


class ShowcaseMockTest(unittest.TestCase):
    def test_fixtures_have_real_defects_and_fixes(self):
        ok_doc1, r1 = review_doc_content(DOC_V1_DEFECTIVE)
        self.assertFalse(ok_doc1)
        self.assertIn('Rollback Plan', r1)
        ok_doc2, _ = review_doc_content(DOC_V2_FIXED)
        self.assertTrue(ok_doc2)

        ok_code1, cr1 = review_code_content(CODE_V1_DEFECTIVE)
        self.assertFalse(ok_code1)
        self.assertIn('count=1', cr1)
        ok_code2, _ = review_code_content(CODE_V2_FIXED)
        self.assertTrue(ok_code2)
        t_ok, _ = run_code_unit_tests(CODE_V2_FIXED)
        self.assertTrue(t_ok)

    def test_end_to_end_concurrent_dual_domain_mock(self):
        with tempfile.TemporaryDirectory(prefix='graft_sc_test_') as td:
            out_dir = Path(td) / 'evidence'
            bundle = run_showcase(out_dir, mode='mock', overlap_delay_s=0.05)

            self.assertTrue(bundle['concurrent_overlap'])
            self.assertEqual(bundle['security_checks']['cross_domain_a2_on_b']['http_status'], 403)
            self.assertEqual(bundle['security_checks']['self_approval_b1']['http_status'], 403)
            self.assertEqual(bundle['token_revocation'], {'a1': 401, 'a2': 401, 'b1': 401, 'b2': 401})

            fa = bundle['flows']['flow_a_doc']
            self.assertEqual(fa['v1_verdict'], 'reject')
            self.assertEqual(fa['v2_verdict'], 'approve')
            self.assertEqual(fa['execution']['outcome'], 'verified')
            self.assertEqual(
                fa['execution']['direct_readback_sha256'],
                fa['execution']['port_readback_sha256'],
            )

            fb = bundle['flows']['flow_b_code']
            self.assertEqual(fb['v1_verdict'], 'reject')
            self.assertEqual(fb['v2_verdict'], 'approve')
            self.assertEqual(fb['execution']['outcome'], 'verified')
            self.assertTrue(fb['execution']['target_unit_test']['passed'])
            self.assertEqual(fb['p0_rollback']['outcome'], 'rolled_back')
            self.assertTrue(fb['p0_rollback']['before_equals_after'])

            for rel in (
                'evidence_bundle.json',
                'ledger_export.jsonl',
                'summary.md',
                'SHA256SUMS.txt',
                'agent_logs/a1_doc_proposer.jsonl',
                'agent_logs/a2_doc_approver.jsonl',
                'agent_logs/b1_code_proposer.jsonl',
                'agent_logs/b2_code_approver.jsonl',
                'panes/pane_a.log',
                'panes/pane_b.log',
                'panes/pane_sha.log',
                'panes/pane_sec.log',
            ):
                self.assertTrue((out_dir / rel).is_file(), f'missing {rel}')


if __name__ == '__main__':
    unittest.main()
