"""Opt-in fixed-host intelligence lookups; no source code is transmitted."""
import asyncio
import base64
from datetime import datetime, timezone
import os
import re
import httpx
from .scanner import normalize, redact

async def osv_lookup(packages):
    """Query exact supplied versions; incomplete provider responses remain partial."""
    if not packages: return {'status':'Not run','matches':[],'detail':'No supported exact dependency versions were supplied.'}
    try:
        async with httpx.AsyncClient(timeout=12,trust_env=False,follow_redirects=False) as client:
            response=await client.post('https://api.osv.dev/v1/querybatch',json={'queries':[{'package':{'name':p['name'],'ecosystem':p['ecosystem']},'version':p['version']} for p in packages]})
            response.raise_for_status()
            results=response.json()['results']
            if not isinstance(results,list) or len(results)!=len(packages): raise ValueError()
            matches=[]; partial=False
            for package,result in zip(packages,results):
                if result.get('next_page_token'): partial=True
                for vuln in result.get('vulns',[])[:100]:
                    vid=vuln.get('id','')
                    if isinstance(vid,str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,150}',vid):
                        matches.append(dict(package,id=vid,aliases=[],summary='Known advisory matches this supplied package version.',reference='https://osv.dev/vulnerability/'+vid))
                if len(result.get('vulns',[]))>100: partial=True
            semaphore=asyncio.Semaphore(5)
            async def enrich(vid):
                async with semaphore:
                    try:
                        r=await client.get('https://api.osv.dev/v1/vulns/'+vid)
                        r.raise_for_status()
                        data=r.json()
                        return vid,{'aliases':[a for a in data.get('aliases',[]) if isinstance(a,str)][:20],'summary':str(data.get('summary',''))[:1000] or 'Known advisory matches this supplied version.'}
                    except (httpx.HTTPError,ValueError,TypeError): return vid,None
            ids=list(dict.fromkeys(m['id'] for m in matches))[:20]
            details=dict(await asyncio.gather(*(enrich(vid) for vid in ids)))
            for item in matches:
                if details.get(item['id']): item.update(details[item['id']])
            return {'status':'Partial' if partial else 'Completed','matches':matches,'packages_checked':len(packages),'detail':'Matches are based on supplied versions, not verified deployment or exploitability. Advisory details/CVE aliases fetched for up to 20 unique IDs. Pagination or result limits make the report partial when applicable.','checked_at':datetime.now(timezone.utc).isoformat()}
    except (httpx.HTTPError,ValueError,KeyError,TypeError,AttributeError):
        return {'status':'Unavailable','matches':[],'detail':'OSV could not return a valid response. No clean-dependency conclusion can be made.'}

async def reputation_lookup(raw):
    url=normalize(raw)
    key=os.environ.get('SENTINEL_VT_API_KEY','')
    if not key: return {'status':'Not configured','detail':'Set SENTINEL_VT_API_KEY on the server to retrieve existing VirusTotal URL reports. No reputation check ran.'}
    identifier=base64.urlsafe_b64encode(url.encode()).decode().rstrip('=')
    try:
        async with httpx.AsyncClient(timeout=12,trust_env=False,follow_redirects=False) as client:
            response=await client.get('https://www.virustotal.com/api/v3/urls/'+identifier,headers={'x-apikey':key})
            if response.status_code==404: return {'status':'Unknown','detail':'VirusTotal has no stored report for this URL. It was not submitted for a new scan.'}
            if response.status_code in (401,403,429): return {'status':'Unavailable','detail':'VirusTotal rejected the key, permissions or request quota. No reputation conclusion is available.'}
            response.raise_for_status()
            attributes=response.json()['data']['attributes']
            stats=attributes.get('last_analysis_stats',{})
            stats={k:v for k,v in stats.items() if k in ('malicious','suspicious','harmless','undetected','timeout') and isinstance(v,int)}
            return {'status':'Existing report retrieved','target':redact(url),'stats':stats,'last_analysis_date':attributes.get('last_analysis_date'),'detail':'Provider detection counts are not proof of safety or a specific scam. A stored report can be stale; no new scan was submitted.'}
    except (httpx.HTTPError,ValueError,KeyError,TypeError,AttributeError):
        return {'status':'Unavailable','detail':'VirusTotal could not return a valid report. No reputation conclusion is available.'}
