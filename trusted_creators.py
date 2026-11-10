"""Small tenant-safe helpers for trusted-author updates.

Never use a new YouTube lookup to remove a record already stored by channel ID.
"""
from __future__ import annotations

def remove_existing(store, account_id: str, channel_id: str, author_id: str) -> None:
    """Only remove an ID already present in this account/channel's allowlist."""
    if not author_id or len(author_id) > 200:
        raise ValueError('Select Remove beside an author already on your trusted list.')
    if author_id not in store.list_allow(account_id, channel_id):
        raise ValueError('This author is not on your trusted list.')
    store.update_allow(account_id, channel_id, author_id, add=False)
