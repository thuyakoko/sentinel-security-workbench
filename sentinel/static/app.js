'use strict';
const $ = id => document.getElementById(id);
let config, report, busy = false;
const el = (tag, text, className) => { const n = document.createElement(tag); if (text !== undefined) n.textContent = text; if (className) n.className = className; return n; };
async function requestJSON(path, options = {}, timeout = 5000) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeout);
  try {
    const response = await fetch(path, {...options, signal: controller.signal});
    let data;
    try { data = await response.json(); } catch { throw Error('The server returned an unreadable response. Restart Sentinel and reload this page.'); }
    if (!response.ok) throw Error(typeof data.detail === 'string' ? data.detail : 'The request could not be completed. Check the URL and try again.');
    return data;
  } catch (error) {
    if (error.name === 'AbortError') throw Error('The request timed out. Check that Sentinel is running, then try again.');
    if (error instanceof TypeError) throw Error('Cannot reach Sentinel. Start the local app and reload this page.');
    throw error;
  } finally { clearTimeout(timer); }
}
function showError(message) { $('error').textContent = message; $('error').hidden = false; $('error').scrollIntoView({behavior:'smooth',block:'center'}); }
document.querySelector('[data-view="overview"]').addEventListener('click', () => $('scan-form').scrollIntoView({behavior:'smooth'}));
$('scan-form').addEventListener('submit', async event => {
  event.preventDefault();
  if (busy) return;
  $('error').hidden = true;
  if (!$('authorized').checked) { showError('Please confirm that you own this hostname or have permission to inspect it, then click Analyze website.'); $('authorized').focus(); return; }
  busy = true;
  $('scan-button').disabled = true;
  $('demo').disabled = true;
  $('results').hidden = true;
  $('progress').hidden = false;
  $('scan-status').textContent = 'Scan started. Results will appear automatically.';
  const started = Date.now();
  $('progress-text').textContent = 'Starting automatic inspection…';
  const timer = setInterval(() => { $('progress-text').textContent = `Discovering and inspecting public pages… ${Math.floor((Date.now()-started)/1000)}s elapsed (60s crawl budget; optional intelligence can take longer)`; }, 1000);
  try {
    // Refresh on every submission: server restarts cannot leave a stale UI token.
    config = await requestJSON('/api/config');
    const data = await requestJSON('/api/scan', {method:'POST', headers:{'Content-Type':'application/json','X-Sentinel-Token':config.token}, body:JSON.stringify({url:$('url').value.trim(),mode:'assessment',authorized:true,local_testing:$('local-testing').checked,check_reputation:$('url-reputation').checked,check_public_versions:$('url-osv').checked,max_pages:Number($('max-pages').value)})}, 125000);
    showReport(data);
    $('scan-status').textContent = `${data.verdict}. ${data.findings.length} finding(s).`;
  } catch (error) { showError(error.message); $('scan-status').textContent = 'Scan did not finish. See the error above.'; }
  finally { clearInterval(timer); $('progress').hidden = true; $('scan-button').disabled = false; $('demo').disabled = false; busy = false; }
});
function fillList(id, values) { $(id).replaceChildren(...values.map(v => el('li', v))); }
function showReport(data) { report = data; $('results').hidden = false; $('empty').hidden = true; $('report-label').textContent = data.sample ? 'SAMPLE REPORT · SYNTHETIC DATA' : 'ASSESSMENT REPORT'; $('verdict').textContent = data.verdict; $('target').textContent = `${data.target} · ${data.elapsed_ms} ms · ${data.safety}`; $('finding-count').textContent = data.findings.length; const ranks = ['high', 'medium', 'low', 'info']; $('severity').textContent = ranks.find(s => data.findings.some(f => f.severity === s)) || 'None'; $('coverage-count').textContent = (data.checks || []).filter(c => !['Skipped','Not applicable','Incomplete'].includes(c.status)).length; fillList('coverage', data.coverage); fillList('redirects', data.redirects.length ? data.redirects.map(r => `${r.status} · ${r.url}`) : ['No responses recorded.']); fillList('limitations', data.limitations); $('filter').value = 'all';
$('page-filter').replaceChildren(el('option','All pages')); $('page-filter').firstChild.value = 'all';
for (const page of data.pages || []) { const option = el('option',page.final_url); option.value = page.final_url; $('page-filter').append(option); }
$('crawl-summary').hidden = !data.crawl; $('page-inventory').hidden = !data.crawl;
$('page-list').replaceChildren(); $('skipped-list').replaceChildren();
$('script-inventory').hidden = !(data.scripts || []).length; $('script-list').replaceChildren();
for (const script of data.scripts || []) {
 const item = el('article',undefined,'page-item'); item.append(el('strong',script.url),el('p',script.status + ' · ' + script.detail));
 for (const o of script.observations) item.append(el('p',`${o.name}: ${o.count} match(es), line(s) ${o.lines.join(', ')}. ${o.confidence}. ${o.prevention}`));
 if (!script.observations.length) item.append(el('p',script.status === 'Inspected' ? 'No matching API patterns found; this is not proof of safe JavaScript.' : 'No script conclusion is available.'));
 $('script-list').append(item);
}

if (data.crawl) {
  $('crawl-summary').textContent = `${data.crawl.pages_scanned} page(s) assessed · ${data.crawl.pages_discovered} eligible page(s) discovered · ${data.crawl.pending} pending · ${data.crawl.requests} requests. This covers discovered public pages, not every possible page.`;
  for (const page of data.pages) {
    const item = el('article', undefined, 'page-item');
    item.append(el('strong',page.title || 'Untitled response'), el('p', page.final_url), el('span',`${page.status || 'No response'} · ${page.completion} · ${page.finding_count} finding(s)`, 'badge'));
    item.append(el('p', `${page.links_found} links · ${page.forms} forms · ${page.password_fields} password fields · ${Object.entries(page.assets).map(([kind,count]) => count+' '+kind).join(' · ') || 'No media/script references recorded'}`));
    if (page.completion !== 'complete') item.append(el('p',page.notes.join(' ')));
    $('page-list').append(item);
  }
  for (const [reason,count] of Object.entries(data.crawl.skipped_counts)) $('skipped-list').append(el('p',`${count} · ${reason}`));
  for (const skipped of data.crawl.skipped_examples) $('skipped-list').append(el('p',`${skipped.reason}: ${skipped.url}`, 'helper'));
  if (!data.crawl.skipped_examples.length) $('skipped-list').append(el('p','No skipped links recorded. Undiscovered routes are not included.'));
}
renderFindings();
$('url-intelligence-results').replaceChildren();
if (data.reputation) {
 const r=data.reputation; $('url-intelligence-results').append(el('h3','URL reputation'),el('p',`${r.status}: ${r.detail}`));
 if(r.stats) $('url-intelligence-results').append(el('p',`Provider detection counts: ${JSON.stringify(r.stats)}. Last analysis: ${r.last_analysis_date ? new Date(r.last_analysis_date*1000).toLocaleString() : 'unknown'}`));
}
if(data.dependency_result) {
 const d=data.dependency_result; $('url-intelligence-results').append(el('h3','Public component advisories'),el('p',`${d.status}: ${d.detail}`),el('p','Only recognized explicit jQuery/lodash version banners are currently supported. A banner does not verify backend dependencies or exploitability.'));
 for(const m of d.matches || []) { const n=el('article',undefined,'finding'); n.append(el('strong',`${m.name} ${m.version}: ${m.id}`),el('p',m.location),el('p',m.summary),el('p',`Aliases: ${m.aliases.join(', ')}`)); const a=el('a','Advisory and remediation ↗'); a.href=m.reference; a.target='_blank'; a.rel='noopener noreferrer'; n.append(a); $('url-intelligence-results').append(n); }
}
fillList('not-tested', data.not_tested || ['Synthetic report; no tests performed.']);
$('check-results').replaceChildren();
for (const check of data.checks || []) { const item = el('div', undefined, 'check-result'); item.append(el('strong',check.name), el('span',check.status,'badge ' + (check.status === 'Finding' ? 'medium' : 'info')), el('p',check.detail), el('p',check.location || data.target)); $('check-results').append(item); }
$('results').scrollIntoView({behavior:'smooth',block:'start'}); $('results').focus({preventScroll:true}); }
function renderFindings() { $('findings').replaceChildren(); const items = report.findings.filter(f => ($('filter').value === 'all' || f.severity === $('filter').value) && ($('page-filter').value === 'all' || f.location === $('page-filter').value || (f.affected_pages || []).includes($('page-filter').value))); if (!items.length) $('findings').append(el('p', report.findings.length ? 'No findings match this filter.' : 'No signals found in the checks performed. This does not establish safety.')); for (const f of items) { const d = el('details', undefined, 'finding'); const s = el('summary'); s.append(el('span', f.severity.toUpperCase(), `badge ${f.severity}`), document.createTextNode(f.title)); d.open = true; d.append(s, el('p', 'Location: ' + (f.location || report.target)), el('span', f.confidence || 'Observed', 'badge'), el('h4', 'Evidence'), el('p', f.evidence), ...(f.impact ? [el('h4','Why this can be a weak point'),el('p',f.impact)] : []), el('h4', 'Recommended prevention'), el('p', f.remediation), ...(f.source ? [el('h4','Validation in a test environment'),el('p',f.test)] : [])); $('findings').append(d); } }
$('filter').addEventListener('change', renderFindings);
$('page-filter').addEventListener('change', renderFindings);
function download(content, name, type) { const blob = new Blob([content], {type}); const url = URL.createObjectURL(blob); const a = el('a'); a.href = url; a.download = name; a.click(); setTimeout(() => URL.revokeObjectURL(url), 1000); }
$('export-json').addEventListener('click', () => download(JSON.stringify(report, null, 2), 'sentinel-report.json', 'application/json'));
$('export-md').addEventListener('click', () => { const lines = [`# Sentinel ${report.sample ? 'sample ' : ''}assessment`, '', `Target: ${report.target}`, `Date: ${report.created_at || 'Synthetic example'}`, `Mode: ${report.mode}`, '', report.safety, '', '## Scope and coverage', ...report.coverage.map(c => '- ' + c), '', '## Pages assessed', ...(report.pages || []).map(p => `- ${p.final_url}: HTTP ${p.status || 'unavailable'}, ${p.completion}, ${p.finding_count} findings. ${p.links_found} links, ${p.forms} forms.`), '', '## JavaScript content', ...(report.scripts || []).flatMap(s => [`- ${s.url}: ${s.status}. ${s.detail}`, ...s.observations.map(o => `  - ${o.name}: ${o.count} matches; lines ${o.lines.join(', ')}. ${o.confidence}. ${o.prevention}`)]), '', '## Skipped links', ...(report.crawl?.skipped_examples || []).map(s => `- ${s.url}: ${s.reason}`), '', '## Automatic checks', ...(report.checks || []).map(c => `- ${c.name} (${c.location || report.target}): ${c.status}. ${c.detail}`), '', '## Observed findings']; report.findings.forEach((f,i) => lines.push('', `### ${i+1}. ${f.title} (${f.severity})`, '', 'Evidence: ' + f.evidence, '', 'Location: ' + (f.location || report.target), '', 'Confidence: ' + (f.confidence || 'Observed'), '', 'Possible impact: ' + (f.impact || 'See evidence and remediation.'), '', 'Prevention: ' + f.remediation)); lines.push('', '## Optional intelligence', JSON.stringify({reputation:report.reputation,components:report.dependency_result},null,2), '', '## Limitations', ...report.limitations.map(n => '- ' + n), '', '## Not tested by this scan', ...(report.not_tested || []).map(g => '- ' + g), '', '## Responsible disclosure', 'Confirm scope and reproduce on test data. Privately share the minimum necessary evidence through the owner’s published security contact. Agree on remediation and retest before public disclosure.'); download(lines.join('\n'), 'sentinel-owner-report.md', 'text/markdown'); });
$('demo').addEventListener('click', () => showReport({sample:true, mode:'assessment', target:'https://demo.example/', elapsed_ms:248, safety:'Synthetic example — no website was contacted.', verdict:'Review signals found', coverage:['URL structure','Response headers','Cookie attributes','Static HTML configuration'], redirects:[{status:200,url:'https://demo.example/'}], limitations:['This is synthetic demonstration data, not a scan of a real website.', 'Application vulnerabilities and malware reputation have not been tested.'], findings:[{title:'Content Security Policy is absent',severity:'low',evidence:'The sample response does not include Content-Security-Policy. This alone does not establish XSS.',test:'Inspect representative response headers, then review script sources and inline script requirements.',remediation:'Deploy a tested Content-Security-Policy and address unsafe rendering in application code.'},{title:'Cookie attributes need review',severity:'low',evidence:'A synthetic response cookie lacks Secure and SameSite; no cookie values are displayed.',test:'Determine whether it is a session cookie and review its intended cross-site behavior.',remediation:'Apply Secure, HttpOnly and a suitable SameSite policy to session cookies.'}]}));
