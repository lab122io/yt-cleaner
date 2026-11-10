"""Isolated adapter to ThioJoe's unmodified, GPL-3.0 filter routines.

Every evaluation is executed in a fresh Python process. Upstream imports change
cwd and use module global state; sharing those globals between web users is unsafe.
"""
from __future__ import annotations
import json
import os
from pathlib import Path
import subprocess
import sys

class EngineError(RuntimeError):
    pass

def source_folder(path: str) -> Path:
    root = Path(path).expanduser().resolve()
    for fname in ('YTSpammerPurge.py','Scripts/operations.py','Scripts/prepare_modes.py',
                  'Scripts/filter_variables.py','assets/rootZoneDomainList.txt'):
        if not (root / fname).is_file():
            raise EngineError(f'Original source missing: {fname}. Check THIOJOE_PATH.')
    return root

def evaluate_comments(original_path: str, comments: list[dict], *, owner_id: str,
                      owner_name: str, mode: str='AutoSmart', search: str='',
                      extra_options: dict | None=None) -> list[dict]:
    root = Path(original_path).expanduser().resolve() if mode == 'RepeatOnly' else source_folder(original_path)
    if len(comments)>500:
        raise EngineError('Maximum 500 comments per video')
    payload = json.dumps({'path':str(root),'comments':comments,'owner_id':owner_id,
                          'owner_name':owner_name,'mode':mode,'search':search,
                          'extra_options':extra_options or {}}, ensure_ascii=False)
    # Do not supply Google credentials or app secret to the original engine.
    child_env = {key: os.environ[key] for key in (
        'PATH','SystemRoot','WINDIR','TEMP','TMP','TMPDIR','HOME','USERPROFILE','LANG','LC_ALL','PYTHONPATH'
        ) if key in os.environ}
    child_env['PYTHONIOENCODING'] = 'utf-8'
    try:
        run = subprocess.run([sys.executable, str(Path(__file__).with_name('filter_worker.py'))],
            input=payload, text=True, capture_output=True, timeout=40, env=child_env,
            encoding='utf-8', errors='replace')
    except subprocess.TimeoutExpired as exc:
        raise EngineError('Original filter timed out; reduce comments or review patterns.') from exc
    if run.returncode or not run.stdout:
        raise EngineError('Original filter subprocess failed. See server diagnostics (no tokens are logged).')
    try:
        outcome = json.loads(run.stdout)
    except ValueError as exc:
        raise EngineError('Invalid response from original filter worker') from exc
    if not outcome.get('ok'):
        raise EngineError(str(outcome.get('error','Unknown filter error'))[:300])
    return outcome['rows']
