"""Offline unit tests: no Google credentials, network, Flask, or upstream download."""
import os
import tempfile
from pathlib import Path
import unittest

TESTDIR=tempfile.TemporaryDirectory(prefix='spamshield-test-')
os.environ['SPAMSHIELD_DATA_DIR']=TESTDIR.name
import channel_queue as q
import security_store as sec
from extra_filters import normalized, apply_extra_filters, options_from_form, contains_term

class CoreTests(unittest.TestCase):
    def make_job(self, videos=9, opts=None):
        opts=opts or {'general_rules':True}
        with q.connect() as cx:
            jid=q.create_job(cx,'userA','UC_OWNER','UPLOADS','AutoSmart','',opts)
            q.add_playlist_page(cx,jid,{'items':[{'contentDetails':{'videoId':f'v{i:010}'},'snippet':{'title':f'Video {i}'}} for i in range(videos)],'pageInfo':{'totalResults':videos}})
        return jid
    def setUp(self):
        with q.connect() as cx:
            cx.execute('DELETE FROM jobs')
    def row(self, video,comment_id, author, body,reason='No filter match'):
        return {'id':comment_id,'video_id':video,'author_id':author,'author':'Test viewer',
                'text':body,'published_at':'2026-11-09T01:00:00Z','flagged':False,'reason':reason}
    def scan_four(self,jid,items=None):
        with q.connect() as cx:
            self.assertTrue(q.claim_batch(cx,jid))
            n=q.schedule_four(cx,jid)
            self.assertTrue(1<=n<=4)
            for j in range(n):
                v=q.claim_one(cx,jid)
                self.assertIsNotNone(v)
                rows=items(j,v['video_id']) if items else []
                q.record_one(cx,jid,{'video_id':v['video_id'],'rows':rows})
            self.assertTrue(q.finish_four(cx,jid))
            return q.status(cx,cx.execute('SELECT * FROM jobs WHERE id=?',(jid,)).fetchone())
    def test_any_length_duplicates(self):
        for x in ['A','Hi','😊','!','ab']:
            self.assertEqual(normalized(x),normalized('  '+x.upper()+' '))
    def test_normalization_not_substring(self):
        self.assertNotEqual(normalized('Hi'),normalized('History'))
        self.assertNotEqual(normalized('Hi'),normalized('Hello'))
    def test_whole_word(self):
        self.assertTrue(contains_term('Hi telegram!', 'telegram'))
        self.assertFalse(contains_term('spamming', 'spam'))
    def test_exact_same_author_2_copies(self):
        jid=self.make_job(4)
        def rows(n,v):
            return [self.row(v,'C'+str(n),'UC_AUTHOR','Hi' if n==0 else ('HI' if n==1 else ('Something else' if n==2 else 'Other content')))]
        st=self.scan_four(jid,rows)
        duplicates=[r for r in st['rows'] if r['flagged']]
        self.assertEqual(len(duplicates),2)
        self.assertTrue(all('Exact same-account' in r['reason'] for r in duplicates))
    def test_other_accounts_not_duplicate(self):
        jid=self.make_job(4)
        st=self.scan_four(jid, lambda n,v:[self.row(v,'Q'+str(n),'UC_A'+str(n),'Hi')])
        self.assertEqual(st['review_count'],0)
    def test_owner_exclusion(self):
        jid=self.make_job(4)
        st=self.scan_four(jid, lambda n,v:[self.row(v,'O'+str(n),'UC_OWNER','Hi')])
        self.assertEqual(st['review_count'],0)
    def test_trusted_exclusion(self):
        jid=self.make_job(4)
        st=self.scan_four(jid, lambda n,v:[self.row(v,'T'+str(n),'UC_TRUSTED','Hi','Trusted author — excluded')])
        self.assertEqual(st['review_count'],0)
    def test_batch_review_gate(self):
        jid=self.make_job(9)
        st=self.scan_four(jid)
        self.assertEqual(st['state'],'review');self.assertEqual(st['completed'],4)
        with q.connect() as cx:
            self.assertFalse(q.claim_batch(cx,jid))
            q.mark_reviewed(cx,jid)
        st=self.scan_four(jid)
        self.assertEqual(st['completed'],8)
        with q.connect() as cx:q.mark_reviewed(cx,jid)
        st=self.scan_four(jid)
        self.assertEqual(st['completed'],9)
        with q.connect() as cx:
            q.mark_reviewed(cx,jid)
            self.assertEqual(q.current_job(cx,'userA','UC_OWNER')['state'],'complete')
    def test_duplicates_across_batches_retro(self):
        jid=self.make_job(8)
        self.scan_four(jid, lambda n,v:[self.row(v,'FIRST' if n==0 else 'J'+str(n),'UC_A','Hi' if n==0 else str(n))])
        with q.connect() as cx:q.mark_reviewed(cx,jid)
        st=self.scan_four(jid, lambda n,v:[self.row(v,'SECOND' if n==0 else 'L'+str(n),'UC_A',' hi ' if n==0 else 'new'+str(n))])
        self.assertEqual(st['retro_count'],1)
        flagged={r['comment_id'] for r in st['rows'] if r['flagged']}
        self.assertTrue({'FIRST','SECOND'}<=flagged)
    def test_claim_one_no_double(self):
        jid=self.make_job(4)
        with q.connect() as cx:
            q.claim_batch(cx,jid);q.schedule_four(cx,jid)
            v=q.claim_one(cx,jid);w=q.claim_one(cx,jid)
            self.assertNotEqual(v['video_id'],w['video_id'])
            q.return_one(cx,jid,v['video_id'])
            x=q.claim_one(cx,jid)
            self.assertEqual(x['video_id'],v['video_id'])
    def test_bounded_rate_and_quota(self):
        sec.quota_take('myuser',50,limit=100,per_account=100)
        sec.quota_take('myuser',50,limit=100,per_account=100)
        with self.assertRaises(ValueError):sec.quota_take('myuser',1,limit=100,per_account=100)
        self.assertTrue(sec.rate_allow('unit','key',maximum=1,period=60))
        self.assertFalse(sec.rate_allow('unit','key',maximum=1,period=60))
    def test_allowlist_isolated(self):
        sec.update_allow('a','ch1','UC_One',add=True)
        self.assertIn('UC_One',sec.list_allow('a','ch1'))
        self.assertNotIn('UC_One',sec.list_allow('b','ch1'))
        self.assertNotIn('UC_One',sec.list_allow('a','ch2'))
        sec.delete_account('a','ch1')
        self.assertNotIn('UC_One',sec.list_allow('a','ch1'))
    def test_extra_rules(self):
        with tempfile.TemporaryDirectory() as temp:
            base=Path(temp)/'SpamPurge_Resources'/'Spam_Lists';base.mkdir(parents=True)
            (base/'SpamDomainsList.txt').write_text('bad-domain.example\n')
            (base/'SpamAccountsList.txt').write_text('scamuser\n')
            (base/'SpamThreadsList.txt').write_text('contact me quickly\n')
            rows=[self.row('v','c1','UC_X','Check https://bad-domain.example')]
            apply_extra_filters(rows,options={'special_lists':True},root=Path(temp),owner_id='UC_OWNER')
            self.assertTrue(rows[0]['flagged'])
    def test_trusted_ignores_special(self):
        with tempfile.TemporaryDirectory() as temp:
            rows=[self.row('v','c','UC_A','telegram')]
            apply_extra_filters(rows,options={'normal_rules':True,'keywords':['telegram']},root=Path(temp),owner_id='UC_OWNER',whitelist={'UC_A'})
            self.assertFalse(rows[0]['flagged'])
    def test_maximum_four_not_five(self):
        jid=self.make_job(100)
        st=self.scan_four(jid)
        self.assertEqual(st['completed'],4)
        self.assertEqual(len(st['videos']),4)
    def test_clear_account_tenant_scope(self):
        jid=self.make_job(3)
        with q.connect() as cx:
            other=q.create_job(cx,'userB','UC_OTHER','OTHER','AutoSmart','',{'general_rules':True})
            q.clear_account(cx,'userA')
            self.assertIsNone(q.current_job(cx,'userA','UC_OWNER'))
            self.assertIsNotNone(q.current_job(cx,'userB','UC_OTHER'))
    def test_review_required_after_one_video(self):
        jid=self.make_job(1)
        st=self.scan_four(jid)
        self.assertEqual(st['state'],'review')
        with q.connect() as cx:self.assertFalse(q.claim_batch(cx,jid))

if __name__=='__main__':unittest.main(verbosity=2)
