from __future__ import annotations
import asyncio
import secrets
import json
import sys
import os
from datetime import datetime, timezone
from pathlib import Path
from typing import Literal
from fastapi import FastAPI, HTTPException, Request
from fastapi.responses import FileResponse
from fastapi.staticfiles import StaticFiles
from starlette.middleware.trustedhost import TrustedHostMiddleware
from pydantic import BaseModel, Field, model_validator
from .scanner import ScanError
from .automatic import UNSUPPORTED

ROOT = Path(__file__).parent
app = FastAPI(title='Sentinel', version='0.5.0', docs_url=None, redoc_url=None)
app.add_middleware(TrustedHostMiddleware, allowed_hosts=['127.0.0.1', 'localhost', 'testserver'])
app.mount('/static', StaticFiles(directory=ROOT / 'static'), name='static')
TOKEN = secrets.token_urlsafe(32)
slots = asyncio.Semaphore(3)

class ScanRequest(BaseModel):
    url: str = Field(min_length=1, max_length=2048)
    mode: Literal['link', 'assessment'] = 'assessment'
    authorized: bool = False
    max_pages: int = Field(default=25, ge=1, le=50)
    local_testing: bool = False
    check_reputation: bool = False
    check_public_versions: bool = False

@app.middleware('http')
async def protection(request: Request, call_next):
    response = await call_next(request)
    response.headers.update({'Content-Security-Policy': "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'", 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', 'Cache-Control': 'no-store'})
    return response

@app.get('/')
async def index():
    return FileResponse(ROOT / 'static/index.html')

@app.get('/api/config')
async def config():
    return {'token': TOKEN, 'not_tested': UNSUPPORTED, 'reputation_configured': bool(os.environ.get('SENTINEL_VT_API_KEY'))}

@app.post('/api/scan')
async def scan(body: ScanRequest, request: Request):
    """Validate browser token and permission before starting a bounded assessment."""
    if not secrets.compare_digest(request.headers.get('x-sentinel-token', ''), TOKEN):
        raise HTTPException(403, 'Reload the app before starting an assessment.')
    if body.mode == 'assessment' and not body.authorized:
        raise HTTPException(400, 'Confirm ownership or explicit permission for the target hostname.')
    if body.local_testing and (body.check_reputation or body.check_public_versions):
        raise HTTPException(400, 'Turn off external intelligence checks for local testing. Local URLs stay on this computer.')
    if slots.locked():
        raise HTTPException(429, 'Three assessments are already running. Try again shortly.')
    async with slots:
        try:
            result = await run_scan(body.url, body.mode, body.max_pages, body.local_testing)
        except ScanError as exc:
            raise HTTPException(400, str(exc)) from None
    result['dependency_result']={'status':'Not requested','matches':[],'detail':'Public component advisory lookup was not requested. Server dependencies cannot be inferred from this URL.'}
    if body.check_public_versions:
        from .intelligence import osv_lookup
        try:
            result['dependency_result']=await asyncio.wait_for(osv_lookup(result.get('component_inventory',[])),30)
        except asyncio.TimeoutError:
            result['dependency_result']={'status':'Unavailable','matches':[],'detail':'Public component lookup timed out; no clean-component conclusion is available.'}
    result['reputation']={'status':'Not requested','detail':'No URL was shared with a reputation provider.'}
    if body.check_reputation:
        from .intelligence import reputation_lookup
        try:
            result['reputation']=await asyncio.wait_for(reputation_lookup(body.url),15)
        except asyncio.TimeoutError:
            result['reputation']={'status':'Unavailable','detail':'Reputation lookup timed out; no safety conclusion is available.'}
    result['created_at'] = datetime.now(timezone.utc).isoformat()
    return result


async def run_scan(url: str, mode: str, max_pages: int = 25, local_testing: bool = False):
    return await run_worker('sentinel.worker', {'url': url, 'mode': mode, 'max_pages': max_pages, 'local_testing': local_testing}, 75)


async def run_worker(module: str, payload: dict, timeout: int):
    """Run bounded work outside the API process; kill and reap workers on timeout."""
    process = await asyncio.create_subprocess_exec(
        sys.executable, '-m', module,
        cwd=str(ROOT.parent), stdin=asyncio.subprocess.PIPE,
        stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.DEVNULL)
    try:
        output, _ = await asyncio.wait_for(process.communicate(json.dumps(payload).encode()), timeout=timeout)
        if process.returncode != 0:
            raise HTTPException(502, 'The scan worker stopped unexpectedly. Please try again.')
        payload = json.loads(output)
        if 'error' in payload:
            raise ScanError(payload['error'])
        return payload['result']
    except asyncio.TimeoutError:
        raise HTTPException(504, f'The analysis exceeded {timeout} seconds and was stopped. Reduce the scope and try again.') from None
    finally:
        if process.returncode is None:
            process.kill()
            await process.wait()


class SourceFile(BaseModel):
    name: str = Field(min_length=1,max_length=240)
    content: str = Field(max_length=100000)

class SourceRequest(BaseModel):
    files: list[SourceFile] = Field(min_length=1,max_length=20)
    authorized: bool = False
    query_osv: bool = False

    @model_validator(mode='after')
    def total_limit(self):
        if sum(len(f.content) for f in self.files)>1000000:
            raise ValueError('Select at most 1,000,000 characters across all files.')
        return self

class ReputationRequest(BaseModel):
    url: str = Field(min_length=1,max_length=2048)
    consent: bool = False


def require_token(request):
    if not secrets.compare_digest(request.headers.get('x-sentinel-token',''),TOKEN):
        raise HTTPException(403,'Reload the app before starting an assessment.')

@app.post('/api/source')
async def source_review(body: SourceRequest, request: Request):
    require_token(request)
    if not body.authorized: raise HTTPException(400,'Confirm permission to analyze these files.')
    if slots.locked(): raise HTTPException(429,'Three analyses are already running. Try again shortly.')
    async with slots:
        try:
            result=await run_worker('sentinel.source_worker',{'files':[f.model_dump() for f in body.files]},30)
        except ScanError as exc:
            raise HTTPException(400,str(exc)) from None
        result['dependency_result']={'status':'Not requested','matches':[],'detail':'Enable OSV lookup to check exact versions. Dependency inventory alone is not a CVE check.'}
        if body.query_osv:
            from .intelligence import osv_lookup
            try: result['dependency_result']=await asyncio.wait_for(osv_lookup(result['packages']),30)
            except asyncio.TimeoutError: result['dependency_result']={'status':'Timed out','matches':[],'detail':'OSV lookup did not finish. No clean-dependency conclusion is available.'}
    result['created_at']=datetime.now(timezone.utc).isoformat()
    return result

@app.post('/api/reputation')
async def reputation(body: ReputationRequest, request: Request):
    require_token(request)
    if not body.consent: raise HTTPException(400,'Confirm sharing this URL with VirusTotal.')
    from .intelligence import reputation_lookup
    try: return await reputation_lookup(body.url)
    except ScanError as exc: raise HTTPException(400,str(exc)) from None
