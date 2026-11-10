"""Single-purpose subprocess: load original engine, evaluate, return JSON only."""
import contextlib
from io import StringIO
import json
import sys
from original_engine_impl import evaluate_comments

def main():
    try:
        req = json.load(sys.stdin)
        with contextlib.redirect_stdout(StringIO()), contextlib.redirect_stderr(StringIO()):
            rows = evaluate_comments(req['path'],req['comments'],
                owner_id=req['owner_id'],owner_name=req['owner_name'],
                mode=req.get('mode','AutoSmart'),search=req.get('search',''),
                extra_options=req.get('extra_options',{}))
        print(json.dumps({'ok':True,'rows':rows},ensure_ascii=False))
    except Exception as exc:
        print(json.dumps({'ok':False,'error':f'{type(exc).__name__}: {str(exc)[:240]}'}))

if __name__ == '__main__':
    main()
