import json
import sys
from .source_audit import analyze_sources, dependencies

if __name__=='__main__':
    try:
        request=json.loads(sys.stdin.read(8100000))
        result=analyze_sources(request['files'])
        result['packages'],result['dependency_skips']=dependencies(request['files'])
        print(json.dumps({'result':result}))
    except Exception:
        print(json.dumps({'error':'Source analysis could not finish. Check file formats and reduce the selection.'}))
