"""Conservative local static review. Uploaded code is parsed, never executed."""
import ast
import json
import re
from pathlib import PurePosixPath

CATEGORIES = ['XSS', 'SQL injection', 'Access control / IDOR', 'Authentication', 'CSRF', 'SSRF', 'Command injection', 'Template injection', 'Path traversal / file inclusion', 'Unsafe uploads', 'Business logic']
RULES = {
 'XSS': ('Untrusted content reaches HTML rendering', 'Unescaped HTML can allow attacker-controlled markup or scripts to execute in another user’s browser.', 'Use context-aware output encoding and textContent; sanitize intentionally allowed HTML with a maintained sanitizer.', 'Pass an inert marker containing < and > through the relevant input in a test fixture and verify it remains encoded text.'),
 'SQL injection': ('Dynamic data reaches SQL query text', 'Mixing input into SQL text may let input change query structure instead of remaining data.', 'Use bound parameters for values; use allowlists for identifiers. Do not interpolate input into SQL.', 'With a test database, verify query text remains fixed and all input values are passed separately as bound parameters.'),
 'Access control / IDOR': ('Object lookup needs an authorization check', 'Loading an object by a caller-supplied identifier may expose another user’s object if authorization is missing. Middleware or service-layer checks may already protect it.', 'Enforce ownership or role permission server-side for each object and action.', 'Create two synthetic accounts and objects; assert that cross-account reads and changes return a denial.'),
 'Authentication': ('Authentication validation may be weakened', 'Disabled signature verification or a literal credential comparison can undermine identity verification.', 'Verify token signatures and expected issuer/audience; use established password hashing and authentication libraries.', 'Use invalid, expired and wrong-audience test tokens; verify all are rejected. Never include real credentials in test fixtures.'),
 'CSRF': ('CSRF protection is explicitly disabled', 'A cookie-authenticated state-changing endpoint may accept requests initiated from another origin. Token-based APIs may intentionally be exempt.', 'Use framework CSRF middleware and Origin validation; choose suitable SameSite cookies.', 'In staging, assert missing and invalid CSRF tokens are rejected for cookie-authenticated state-changing requests.'),
 'SSRF': ('Input controls an outbound request destination', 'A caller-controlled destination may allow the server to reach internal services unless destination and redirect checks are enforced.', 'Validate resolved addresses and redirects, restrict allowed destinations and enforce network egress policy.', 'Use a mocked network client to assert private, loopback and disallowed redirect destinations are rejected.'),
 'Command injection': ('Input may reach command execution', 'Untrusted strings passed to shell execution may be interpreted as commands.', 'Avoid shell=True and os.system; invoke fixed executables with validated argument arrays and least privilege.', 'Mock process execution and verify input stays in a separate argument and cannot change the executable or shell syntax.'),
 'Template injection': ('Input is used as template source', 'Rendering caller-controlled template source may expose template expressions and server-side capabilities.', 'Use fixed template files and pass user input as template data.', 'Use a test template loader to verify caller input is never compiled as a template.'),
 'Path traversal / file inclusion': ('Input controls a filesystem path', 'A caller-controlled path may escape the intended directory or select unintended files.', 'Resolve the path against a fixed allowed root; verify containment and avoid user-selected code includes.', 'Create harmless files inside and outside a temporary allowed directory; assert all escape attempts are rejected.'),
 'Unsafe uploads': ('Original upload name controls storage', 'Using the supplied filename can allow overwrites or unsafe paths. File execution and content validation cannot be inferred from this pattern alone.', 'Generate server-side names, validate type and size, isolate storage and prohibit execution.', 'Use harmless files with duplicate names and mismatched content types; verify rejection or safe generated names.'),
 'Business logic': ('Client input may determine a financial value', 'Trusting a submitted price, discount or amount can break transaction rules. This pattern does not prove the value is trusted downstream.', 'Derive authoritative prices and discounts server-side and enforce workflow invariants with atomic updates.', 'Use synthetic checkout fixtures; assert changing a client price does not change the server-calculated total.'),
}

def dotted(node):
    if isinstance(node,ast.Name): return node.id
    if isinstance(node,ast.Attribute): return dotted(node.value)+'.'+node.attr
    return ''

def analyze_python(name, source):
    tree=ast.parse(source,filename=name)
    findings=[]
    seen=set()
    def emit(category,node,evidence,confidence='Potential weakness'):
        key=(category,node.lineno)
        if key in seen or len(findings)>=150: return
        seen.add(key)
        title,impact,fix,test=RULES[category]
        findings.append(dict(category=category,title=title,severity='medium' if category not in ('Access control / IDOR','Business logic') else 'info',confidence=confidence,location=f'{name}:{node.lineno}',file=name,line=node.lineno,evidence=evidence,impact=impact,remediation=fix,test=test))
    def scope(nodes, parameters=()):
        tainted=set(parameters)
        def taint(node):
            if node is None: return False
            for child in ast.walk(node):
                if isinstance(child,ast.Name) and child.id in tainted: return True
                if isinstance(child,ast.Attribute) and dotted(child).startswith(('request.','request_data.')): return True
                if isinstance(child,ast.Call) and dotted(child.func) in ('input','request.json','request.get_json','request.body'): return True
            return False
        flat=[]
        def walk(node):
            if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef)):
                for decorator in node.decorator_list:
                    if dotted(decorator).endswith('csrf_exempt'):
                        emit('CSRF',decorator,'The handler has a csrf_exempt decorator.')
                args=node.args.posonlyargs+node.args.args+node.args.kwonlyargs
                scope(node.body,[a.arg for a in args if a.arg not in ('self','cls')])
                return
            if isinstance(node,ast.ClassDef):
                for sub in node.body: walk(sub)
                return
            flat.append(node)
            for sub in ast.iter_child_nodes(node): walk(sub)
        for node in nodes: walk(node)
        # Fixed point supports aliases without pretending to provide interprocedural flow.
        for _ in range(5):
            old=len(tainted)
            for node in flat:
                if isinstance(node,(ast.Assign,ast.AnnAssign)) and taint(node.value):
                    targets=node.targets if isinstance(node,ast.Assign) else [node.target]
                    for target in targets:
                        tainted.update(n.id for n in ast.walk(target) if isinstance(n,ast.Name))
            if len(tainted)==old: break
        for node in flat:
            if isinstance(node,(ast.Assign,ast.AnnAssign)) and taint(node.value):
                targets=node.targets if isinstance(node,ast.Assign) else [node.target]
                if any(isinstance(t,ast.Name) and t.id.lower() in ('price','total','amount','discount') for t in targets):
                    emit('Business logic',node,'A financial-value variable is assigned from request data or a function parameter. Downstream validation was not established.','Review point')
            if not isinstance(node,ast.Call): continue
            call=dotted(node.func)
            first=node.args[0] if node.args else None
            keywords={k.arg:k.value for k in node.keywords if k.arg}
            input_arg=first or keywords.get('url') or keywords.get('filename') or keywords.get('path')
            risky=taint(input_arg)
            evidence=f'{call or "Call"} receives data derived from request access or a function parameter. Guards elsewhere may prevent exploitation.'
            if call.endswith(('.execute','.executemany','.raw')) and risky:
                emit('SQL injection',node,evidence)
            if call in ('Markup','mark_safe') and risky: emit('XSS',node,evidence)
            if call.endswith('render_template_string') and risky: emit('Template injection',node,evidence)
            if call in ('requests.get','requests.post','httpx.get','httpx.post','urllib.request.urlopen') and risky:
                emit('SSRF',node,evidence)
            shell=keywords.get('shell')
            if (call in ('os.system','os.popen') and risky) or (call.startswith('subprocess.') and isinstance(shell,ast.Constant) and shell.value is True):
                emit('Command injection',node,evidence if risky else 'A subprocess call enables shell=True. Input provenance and shell metacharacter handling need verification.')
            if call in ('open','send_file','FileResponse') and risky:
                emit('Path traversal / file inclusion',node,evidence)
            if call.endswith('.save') and any(isinstance(n,ast.Attribute) and n.attr=='filename' for a in node.args for n in ast.walk(a)):
                emit('Unsafe uploads',node,'A save call uses an upload filename attribute. Storage-root and content validation were not established.')
            if call.endswith(('.get','.get_or_404')) and risky and not call.startswith(('request.','requests.','httpx.')):
                if any(word in call.lower() for word in ('query','objects','repo','model')):
                    emit('Access control / IDOR',node,evidence,'Review point')
            if call.endswith('jwt.decode') or call=='jwt.decode':
                options=keywords.get('options')
                if isinstance(options,ast.Dict):
                    for k,v in zip(options.keys,options.values):
                        if isinstance(k,ast.Constant) and k.value=='verify_signature' and isinstance(v,ast.Constant) and v.value is False:
                            emit('Authentication',node,'JWT decoding explicitly sets verify_signature=False. Token values are omitted.')
    scope(tree.body)
    return findings

# Non-Python rules are intentionally shallow, line-based indicators.
JS_RULES = [
 ('XSS',r'\.(?:innerHTML|outerHTML)\s*=\s*(?!["\'])\w|dangerouslySetInnerHTML\s*='),
 ('SQL injection',r'\b(?:query|execute)\s*\(\s*`[^`]*\$\{|\b(?:query|execute)\s*\([^\n;]*\+'),
 ('SSRF',r'\b(?:fetch|axios\.get|axios\.post)\s*\(\s*req\.(?:query|body|params)'),
 ('Command injection',r'\b(?:exec|execSync)\s*\([^\n;]*(?:req\.|\$\{|\+)'),
 ('Path traversal / file inclusion',r'\b(?:sendFile|readFile|readFileSync)\s*\([^\n;]*req\.'),
 ('Unsafe uploads',r'\b(?:writeFile|rename|save)\s*\([^\n;]*(?:originalname|originalFilename)'),
 ('Authentication',r'\bjwt\.decode\s*\('),
 ('Business logic',r'\b(?:price|amount|discount|total)\s*=\s*req\.(?:body|query)'),
]

def analyze_sources(files):
    findings=[]; analyzed=[]; skipped=[]
    for file in files:
        name=file['name'].replace('\\','/')[:240]
        ext=PurePosixPath(name).suffix.lower()
        try:
            if ext=='.py':
                items=analyze_python(name,file['content'])
            elif ext in ('.js','.jsx','.ts','.tsx'):
                items=[]
                # Strip block comments while preserving line numbers.
                text=re.sub(r'/\*.*?\*/',lambda m:'\n'*m.group().count('\n'),file['content'],flags=re.S)
                for line_no,line in enumerate(text.splitlines(),1):
                    if line.lstrip().startswith('//'): continue
                    for category,pattern in JS_RULES:
                        if re.search(pattern,line):
                            title,impact,fix,test=RULES[category]
                            items.append(dict(category=category,title=f'{category}: code pattern needs review',severity='info',confidence='Pattern match — data flow not verified',location=f'{name}:{line_no}',file=name,line=line_no,evidence='A matching JavaScript/TypeScript API pattern occurs on this line. Comments, strings and framework behavior can cause false positives; raw source is omitted.',impact=impact,remediation=fix,test=test))
                    if len(items)>=150: break
            else:
                skipped.append({'file':name,'reason':'Not a supported source language. Dependency files are handled separately.'}); continue
            analyzed.append({'file':name,'findings':len(items),'status':'Partial — finding limit reached' if len(items)>=150 else 'Analyzed'})
            findings.extend(items)
        except (SyntaxError,ValueError,RecursionError):
            skipped.append({'file':name,'reason':'Could not parse this Python source; file was not analyzed.'})
    return {'findings':findings,'files':analyzed,'skipped':skipped,'categories':[{'name':c,'status':'Potential weaknesses found' if any(f['category']==c for f in findings) else 'Not run — no supported source analyzed' if not analyzed else 'Not supported for supplied languages' if not any(f['file'].endswith('.py') for f in analyzed) and c not in {r[0] for r in JS_RULES} else 'No rule match — not cleared'} for c in CATEGORIES], 'limitations':['Static heuristics do not execute exploits or establish runtime reachability. Python analysis is function-local and treats function parameters as potentially untrusted. It does not resolve imports, aliases, middleware or sanitizers across files.', 'JavaScript/TypeScript rules are line-based patterns, not a compiler or data-flow engine. Some categories have Python-only rules. No match is not evidence of safety.', 'At most 150 findings per file are returned. Raw code and literal values are omitted from reports, but filenames may still be sensitive. Uploaded files are held in memory for this request and are not executed or saved.']}

def dependencies(files):
    packages=[]; skipped=[]
    for file in files:
        name=file['name'].replace('\\','/')
        base=PurePosixPath(name).name
        if base.startswith('requirements') and base.endswith('.txt'):
            for i,line in enumerate(file['content'].splitlines(),1):
                text=line.strip()
                if not text or text.startswith('#'): continue
                match=re.fullmatch(r'([A-Za-z0-9_.-]+)(?:\[[A-Za-z0-9_,.-]+\])?==([A-Za-z0-9_.+!-]+)(?:\s*#.*)?',text)
                if match: packages.append({'name':match[1],'version':match[2],'ecosystem':'PyPI','location':f'{name}:{i}'})
                else: skipped.append({'file':name,'reason':f'Line {i}: exact simple version pin required; ranges, URLs, markers and includes are not resolved.'})
        elif base=='package-lock.json':
            try:
                lock=json.loads(file['content'])
                entries=lock.get('packages',{})
                if not isinstance(entries,dict): raise ValueError()
                for path,item in entries.items():
                    if path and isinstance(item,dict) and 'node_modules/' in path and isinstance(item.get('version'),str) and re.fullmatch(r'\d+\.\d+\.\d+(?:[-+][A-Za-z0-9.-]+)?',item['version']):
                        package=item.get('name') or path.rsplit('node_modules/',1)[-1]
                        if not isinstance(package,str) or not re.fullmatch(r'(?:@[A-Za-z0-9_.-]+/)?[A-Za-z0-9_.-]+',package): continue
                        packages.append({'name':package,'version':item['version'],'ecosystem':'npm','location':name+' → '+path})
                if not entries: skipped.append({'file':name,'reason':'Only package-lock v2/v3 packages entries are supported.'})
            except (ValueError,AttributeError): skipped.append({'file':name,'reason':'Invalid or unsupported package-lock file.'})
    unique=list({(p['ecosystem'],p['name'],p['version']):p for p in packages}.values())
    return unique[:100],skipped+([{'file':'dependency inventory','reason':'Only the first 100 unique pinned components are queried.'}] if len(unique)>100 else [])
