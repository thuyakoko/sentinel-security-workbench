"""One isolated process per scan; the API enforces its hard lifetime."""
import json
import sys
from .scanner import assess, ScanError, local_target
from contextlib import nullcontext
from .crawler import crawl

if __name__ == '__main__':
    try:
        request = json.loads(sys.stdin.read(8192))
        with local_target(request['url']) if request.get('local_testing') else nullcontext():
            result = crawl(request['url'], request.get('max_pages',25)) if request['mode'] == 'assessment' else assess(request['url'],'link')
        print(json.dumps({'result': result}))
    except ScanError as exc:
        print(json.dumps({'error': str(exc)}))
    except Exception:
        print(json.dumps({'error': 'The scan could not process this response. Try again or inspect another page.'}))
