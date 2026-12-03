'use strict';
let sourceReport;
$('source-files').addEventListener('change', () => { $('selected-files').textContent = Array.from($('source-files').files).map(f => `${f.name} (${Math.round(f.size/1024)} KB)`).join(' · ') || 'No files selected.'; });
async function analyzeFiles(files, sample = false) {
  $('source-error').hidden = true; $('source-results').hidden = true;
  $('source-submit').disabled = true; $('source-demo').disabled = true;
  $('source-status').textContent = 'Analyzing code patterns and collecting evidence…';
  try {
    const settings = await requestJSON('/api/config');
    const result = await requestJSON('/api/source',{method:'POST',headers:{'Content-Type':'application/json','X-Sentinel-Token':settings.token},body:JSON.stringify({files,authorized:true,query_osv:!sample && $('query-osv').checked})},65000);
    sourceReport = {...result,sample};
    $('source-summary').textContent = `${sample ? 'Educational sample · ' : ''}${result.findings.length} potential weakness(es) · ${result.files.length} source file(s)`;
    $('source-categories').replaceChildren();
    for (const c of result.categories) { const n = el('div',undefined,'check-result'); n.append(el('strong',c.name),el('p',c.status)); $('source-categories').append(n); }
    $('source-findings').replaceChildren();
    for (const f of result.findings) {
      const item = el('details',undefined,'finding'); item.open = true;
      item.append(el('summary',`${f.category} · ${f.location}`),el('span',f.confidence,'badge'),el('h3',f.title),el('h4','Evidence'),el('p',f.evidence),el('h4','Why this can be a weak point'),el('p',f.impact),el('h4','How to prevent it'),el('p',f.remediation),el('h4','How to validate in a test environment'),el('p',f.test));
      $('source-findings').append(item);
    }
    if (!result.findings.length) $('source-findings').append(el('p','No rule matches were found in analyzed files. This does not establish that the application is secure.'));
    const dep = result.dependency_result;
    $('dependency-status').textContent = `${dep.status} · ${dep.detail}`;
    $('dependency-findings').replaceChildren();
    for (const m of dep.matches || []) { const item = el('article',undefined,'finding'); item.append(el('h3',`${m.name} ${m.version} · ${m.id}`),el('p',m.location),el('p',m.summary),el('p',`Aliases: ${m.aliases.join(', ') || 'Not available'}`)); const a = el('a','Read the advisory and vendor remediation ↗'); a.href = m.reference; a.target = '_blank'; a.rel = 'noopener noreferrer'; item.append(a); $('dependency-findings').append(item); }
    $('source-files-result').replaceChildren(...[...result.files.map(f => `${f.file}: ${f.status}, ${f.findings} finding(s)`),...result.skipped.map(f => `${f.file}: skipped — ${f.reason}`),...result.dependency_skips.map(f => `${f.file}: ${f.reason}`),...result.packages.map(p => `Dependency: ${p.ecosystem} ${p.name} ${p.version} (${p.location})`)].map(text => el('p',text,'helper')));
    fillList('source-limits',result.limitations);
    $('source-results').hidden = false; $('source-status').textContent = 'Analysis completed. Review findings and coverage limits below.';
    $('source-results').scrollIntoView({behavior:'smooth',block:'start'}); $('source-results').focus({preventScroll:true});
  } catch(e) { $('source-error').hidden = false; $('source-error').textContent = e.message; $('source-status').textContent = 'Analysis did not finish.'; }
  finally { $('source-submit').disabled = false; $('source-demo').disabled = false; }
}
$('source-form').addEventListener('submit',async event => {
 event.preventDefault(); $('source-error').hidden = true;
 try {
  if (!$('source-authorized').checked) throw Error('Confirm permission to analyze the selected files.');
  const files = Array.from($('source-files').files);
  if (!files.length || files.length>20) throw Error('Select between 1 and 20 source/dependency files.');
  if (files.some(f => f.size>400000) || files.reduce((sum,f) => sum+f.size,0)>2000000) throw Error('Selection is too large. Use smaller source files.');
  const payload = await Promise.all(files.map(async f => ({name:f.name,content:await f.text()})));
  if (payload.some(f => f.content.length>100000) || payload.reduce((sum,f) => sum+f.content.length,0)>1000000) throw Error('Limit: 100,000 characters per file and 1,000,000 total.');
  await analyzeFiles(payload);
 } catch(e) { $('source-error').hidden=false; $('source-error').textContent=e.message; }
});
$('source-demo').addEventListener('click',() => analyzeFiles([{name:'educational_example.py',content:`# Synthetic unsafe example: parsed only, never executed.
@csrf_exempt
def example(user_id, destination, template, upload):
    user = User.query.get(user_id)
    price = request.json['price']
    cursor.execute(f"SELECT * FROM users WHERE id = {user_id}")
    content = Markup(request.args['message'])
    page = render_template_string(template)
    response = requests.get(destination)
    subprocess.run(destination, shell=True)
    file = open(request.args['path'])
    upload.save(upload.filename)
    identity = jwt.decode(request.args['token'], options={'verify_signature': False})
    return page
`},{name:'requirements.txt',content:'Flask==0.12.0\n'}],true));
$('source-export').addEventListener('click',() => download(JSON.stringify(sourceReport,null,2),'sentinel-source-report.json','application/json'));
$('reputation-form').addEventListener('submit',async event => {
 event.preventDefault();
 if (!$('reputation-consent').checked) { $('reputation-result').textContent='Confirm sharing this public URL with VirusTotal before checking.'; return; }
 $('reputation-submit').disabled=true; $('reputation-result').textContent='Checking provider configuration and existing report…';
 try {
  const settings=await requestJSON('/api/config');
  const result=await requestJSON('/api/reputation',{method:'POST',headers:{'Content-Type':'application/json','X-Sentinel-Token':settings.token},body:JSON.stringify({url:$('reputation-url').value,consent:true})},20000);
  const timestamp = result.last_analysis_date ? new Date(result.last_analysis_date*1000).toLocaleString() : 'Not available';
  $('reputation-result').textContent=`${result.status}. ${result.detail}${result.stats ? ' Detection counts: '+JSON.stringify(result.stats)+'. Last provider analysis: '+timestamp : ''}`;
 } catch(e) { $('reputation-result').textContent=e.message; }
 finally { $('reputation-submit').disabled=false; }
});

$('source-export-md').addEventListener('click', () => {
 const r = sourceReport;
 const lines = [`# Sentinel source and dependency report${r.sample ? ' — educational sample' : ''}`, '', `Generated: ${r.created_at}`, '', 'Static findings are potential weaknesses, not confirmed exploits. The submitted code was not executed.', '', '## Files analyzed', ...r.files.map(f => `- ${f.file}: ${f.status}; ${f.findings} finding(s)`), '', '## Potential weak points'];
 for (const f of r.findings) lines.push('', `### ${f.category} — ${f.location}`, '', `Confidence: ${f.confidence}`, '', `Evidence: ${f.evidence}`, '', `Possible impact: ${f.impact}`, '', `Prevention: ${f.remediation}`, '', `Validation in a test environment: ${f.test}`);
 lines.push('', '## Component advisories', `${r.dependency_result.status}: ${r.dependency_result.detail}`);
 for (const m of r.dependency_result.matches || []) lines.push('', `### ${m.name} ${m.version} — ${m.id}`, `Location: ${m.location}`, m.summary, `Aliases: ${m.aliases.join(', ')}`, `Reference: ${m.reference}`);
 lines.push('', '## Skipped inputs', ...[...r.skipped,...r.dependency_skips].map(f => `- ${f.file}: ${f.reason}`), '', '## Limitations', ...r.limitations.map(v => '- '+v));
 download(lines.join('\n'),'sentinel-source-report.md','text/markdown');
});
