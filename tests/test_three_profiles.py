"""Regression coverage for the three merged modes and allowlist security state.

Offline only: original Pro engine and live Google API require operator testing.
"""
import tempfile
from pathlib import Path
import unittest

from extra_filters import RuleConfigError
from filter_profiles import profile_settings
from original_engine_impl import evaluate_comments as direct_evaluate

class ThreeProfileTests(unittest.TestCase):
    def row(self, id, author, text):
        return {'id':id, 'author_id':author, 'author':'viewer', 'text':text,
                'video_id':'v1','published_at':'2026-11-10T00:00:00Z'}

    def test_normal_only_custom_text_no_extras(self):
        mode,term,options=profile_settings({'profile':'normal','normal_text':'hello','pro_keywords':'secret'})
        self.assertEqual((mode,term),('Text','hello'))
        self.assertFalse(options['general_rules'])
        self.assertFalse(options.get('special_lists',False))
        self.assertFalse(options.get('sensitive_pass',False))

    def test_normal_rejects_empty_or_too_long(self):
        for phrase in ('', '   ', 'Z'*151):
            with self.assertRaises(RuleConfigError):
                profile_settings({'profile':'normal','normal_text':phrase})

    def test_advanced_only_repetitions(self):
        mode,term,opts=profile_settings({'profile':'advanced','pro_keywords':'telegram'})
        self.assertEqual((mode,term),('RepeatOnly',''))
        self.assertTrue(opts['repetitions_only'])
        self.assertTrue(opts['general_rules'])
        self.assertFalse(opts.get('special_lists',False))
        self.assertFalse(opts.get('thread_rules',False))
        rows=[self.row('c1','UCA','HI'),self.row('c2','UCA','hi'),
              self.row('c3','UCB','hi'),self.row('c4','UCA','hello hello'),
              self.row('c5','UCA','hello\nhello'),self.row('c6','UCA','contact me telegram')]
        out=direct_evaluate('/non-existent-original',rows,owner_id='UCOWNER',owner_name='owner',mode=mode,extra_options=opts)
        self.assertTrue(out[0]['flagged'])
        self.assertTrue(out[1]['flagged'])
        self.assertFalse(out[2]['flagged'])
        self.assertTrue(out[3]['flagged'])
        self.assertTrue(out[4]['flagged'])
        self.assertFalse(out[5]['flagged'])

    def test_advanced_owner_excluded(self):
        _,_,opts=profile_settings({'profile':'advanced'})
        rows=[self.row('a','UCOWNER','Hi'),self.row('b','UCOWNER','Hi')]
        out=direct_evaluate('',rows,owner_id='UCOWNER',owner_name='owner',mode='RepeatOnly',extra_options=opts)
        self.assertEqual([r['flagged'] for r in out],[False,False])
        self.assertEqual(out[0]['reason'],'Channel owner')

    def test_pro_all_rule_groups_enforced(self):
        mode,term,opts=profile_settings({'profile':'pro','pro_keywords':'telegram',
                                        'pro_usernames':'imposter', 'pro_author_ids':'UC123'})
        self.assertEqual((mode,term),('AutoSmart',''))
        for key in ('special_lists','normal_rules','general_rules','thread_rules',
                    'sensitive_pass','repeat_words','repeat_lines'):
            self.assertTrue(opts[key],key)
        self.assertEqual(opts['keywords'],['telegram'])

    def test_ui_cannot_override_mode_extras(self):
        _,_,opts=profile_settings({'profile':'normal','normal_text':'Hi', 'extra_special':'on',
                                    'extra_general':'on','extra_sensitive':'on'})
        self.assertFalse(opts.get('special_lists',False))
        self.assertFalse(opts['general_rules'])

    def test_unknown_profile_rejected(self):
        with self.assertRaises(RuleConfigError):
            profile_settings({'profile':'secret'})

if __name__=='__main__':unittest.main()
