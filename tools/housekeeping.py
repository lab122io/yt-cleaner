"""Run daily as a scheduled task on the server to expire YouTube data."""
import sys
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from dotenv import load_dotenv
load_dotenv(Path(__file__).resolve().parents[1] / '.env')
import channel_queue
import security_store
security_store.purge()
with channel_queue.connect() as cx:
    print('Expired channel jobs:',channel_queue.purge_old(cx,days=28))
print('Housekeeping complete')
