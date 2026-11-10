"""No Flask / OAuth required for tenant-isolated allowlist removal tests."""
import os
import tempfile
import unittest

from trusted_creators import remove_existing

class Store:
    def __init__(self): self.values = {}
    def list_allow(self,account,channel):return self.values.get((account,channel),set()).copy()
    def update_allow(self,account,channel,author_id,*,add):
        entries=self.values.setdefault((account,channel),set())
        if add: entries.add(author_id)
        else: entries.discard(author_id)

class TrustedRemovalTests(unittest.TestCase):
    A='UC'+'a'*22
    B='UC'+'b'*22
    def test_remove_existing_author_without_lookup(self):
        store=Store();store.update_allow('one','my-channel',self.A,add=True)
        remove_existing(store,'one','my-channel',self.A)
        self.assertEqual(store.list_allow('one','my-channel'),set())
    def test_other_account_cannot_remove(self):
        store=Store();store.update_allow('one','channel',self.A,add=True)
        with self.assertRaisesRegex(ValueError,'not on your trusted'):
            remove_existing(store,'other','channel',self.A)
        self.assertIn(self.A,store.list_allow('one','channel'))
    def test_other_channel_cannot_remove(self):
        store=Store();store.update_allow('one','channelA',self.A,add=True)
        with self.assertRaisesRegex(ValueError,'not on your trusted'):
            remove_existing(store,'one','channelB',self.A)
        self.assertIn(self.A,store.list_allow('one','channelA'))
    def test_legacy_invalid_record_can_still_be_removed(self):
        store=Store();store.update_allow('one','channel','UClegacy-format',add=True)
        remove_existing(store,'one','channel','UClegacy-format')
        self.assertEqual(store.list_allow('one','channel'),set())
    def test_invalid_unlisted_input_not_removed(self):
        store=Store();store.update_allow('one','channel',self.A,add=True)
        with self.assertRaises(ValueError):remove_existing(store,'one','channel','@handle')
        self.assertIn(self.A,store.list_allow('one','channel'))

if __name__=='__main__': unittest.main()
