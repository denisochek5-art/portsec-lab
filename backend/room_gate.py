"""PORTSEC ROOM ACCESS R1. R5 for exact R23 homepage. Standard-library WSGI gate, Python 3.7+."""
import hashlib, hmac, html, io, json, os, re, secrets, threading, time
from http.cookies import SimpleCookie
from html.parser import HTMLParser
from urllib.parse import urlsplit, parse_qs

LOGIN = '/__portsec_room_access_r1'
COOKIE = '__Host-portsec_room_r1'
HOME = ('/', '/nexus', '/nexus/')
R23_SHA = '16393e0f540403945ed5d3bc58f6e9ff20cc34746d7d20ecfed7ab18d43d1d82'
R23_ROOMS = ('/port-shield','/core-lookup','/switch-map','/nexus-control','/static/portsec2-solar-r4/observatory.html')
R23_CSP = "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; script-src 'self'; base-uri 'none'; form-action 'none'"
SHIELD = {('/port-shield','GET'),('/port-shield','POST'),('/port-shield/','GET'),('/port-shield/','POST'),('/','POST'),('/api/port-diagnostics','POST'),('/api/port-action-dry-run','POST'),('/api/port-action-execute','POST')}
ROUNDS = 600000
LIFETIME = 8*3600
MAX_BODY = 4096
TAG = re.compile(r'<a\b[^>]*>', re.I)
BUTTON = re.compile(r'<button\b[^>]*>', re.I)
STYLE = '''<style id="room-access-r1-style">
#room-access-r1-form{position:absolute;top:12px;left:50%;transform:translateX(-50%);z-index:10000;display:block;margin:0;padding:0;width:clamp(100px,14vw,200px);max-width:40vw}
#room-access-r1-code{box-sizing:border-box;width:100%;height:30px;border:1px solid rgba(151,184,218,.58);border-radius:8px;background:rgba(9,18,31,.56);color:#eaf7ff;padding:3px 10px;outline:none;font-size:15px;letter-spacing:3px;box-shadow:inset 0 0 8px rgba(58,146,224,.08)}
#room-access-r1-code:focus{border-color:#57d9ff;box-shadow:0 0 12px rgba(70,199,255,.28)}
#room-access-r1-form[data-denied="yes"] #room-access-r1-code{border-color:#d25d64}
.room-access-r1-locked{filter:grayscale(1)!important;pointer-events:none!important;cursor:default!important;opacity:.76!important;transform:none!important}
@media(max-width:600px){#room-access-r1-form{top:12px;left:12px;transform:none;width:95px}#room-access-r1-code{height:23px;font-size:12px}}
</style>'''

class Tags(HTMLParser):
    def __init__(self):
        HTMLParser.__init__(self, convert_charrefs=True); self.tags=[]
    def handle_starttag(self, tag, attrs): self.tags.append((tag, dict(attrs)))

def attrs_of(tag):
    p=Tags(); p.feed(tag); return p.tags[0][1] if len(p.tags)==1 else {}

def cards(source):
    p=Tags();p.feed(source)
    out=[a.get('href','') for t,a in p.tags if t=='a' and 'room' in a.get('class','').split()]
    if tuple(out)!=R23_ROOMS or hashlib.sha256(source.encode('utf-8')).hexdigest()!=R23_SHA:
        raise ValueError('Homepage card contract not recognised')
    return out

def asset_urls(source):
    p=Tags();p.feed(source);urls=set()
    for t,a in p.tags:
        if t in ('img','script','source'): urls.add(a.get('src',''))
        if t=='link' and a.get('rel','').lower() in ('stylesheet','icon','shortcut icon'): urls.add(a.get('href',''))
    urls.update(x.strip(' \t\r\n\'"') for x in re.findall(r'url\(([^)]*)\)',source,re.I))
    result=set()
    for u in urls:
        if not u or u.startswith(('data:','#')): continue
        # Only exact internal, literal asset references; never grant a URL prefix.
        if not u.startswith('/') or u.startswith('//') or not re.fullmatch(r'/[A-Za-z0-9_./-]+(?:\?[A-Za-z0-9_=&.-]+)?',u) or '..' in u: raise ValueError('Unknown asset reference')
        result.add(u)
    return sorted(result)

def render_home(source,role,expected,denied=False,action_url=LOGIN):
    if cards(source)!=list(expected): raise ValueError('Homepage changed')
    if 'room-access-r1-form' in source: raise ValueError('Duplicate gate markup')
    def anchor(m):
        a=attrs_of(m.group(0));classes=a.get('class','').split();href=a.get('href')
        if 'room' not in classes: return m.group(0)
        if role=='full' or (role=='shield' and href=='/port-shield'): return m.group(0)
        a.pop('href',None);a.pop('target',None);a.pop('onclick',None);a['class']=' '.join(classes+['room-access-r1-locked']);a['aria-disabled']='true';a['tabindex']='-1'
        return '<a '+ ' '.join(k+'="'+html.escape(v or '',quote=True)+'"' for k,v in a.items())+'>'
    def button(m):
        a=attrs_of(m.group(0))
        if a.get('id')=='nexus-control-open' and role!='full':
            return m.group(0)[:-1]+' disabled aria-disabled="true" style="filter:grayscale(1);opacity:.65;pointer-events:none">'
        return m.group(0)
    source=TAG.sub(anchor,source);source=BUTTON.sub(button,source)
    # No visible label/placeholder/submit button; Enter submits the password field.
    form='<form id="room-access-r1-form" method="post" action="'+html.escape(action_url,quote=True)+'" autocomplete="off" data-denied="'+('yes' if denied else 'no')+'"><input id="room-access-r1-code" type="password" name="code" aria-label="Код доступа" autocomplete="off" maxlength="128"></form>'
    # R23 has an implied closing head and an explicit restrictive CSP meta tag.
    old='content="'+R23_CSP+'" http-equiv="Content-Security-Policy"'
    if source.count(old)!=1: raise ValueError('Homepage CSP contract')
    source=source.replace(old,old.replace("form-action 'none'","form-action 'self'"),1)
    source,n=re.subn(r'</style><body>',lambda m:'</style>'+STYLE+'<body>',source,count=1)
    if n!=1: raise ValueError('No head')
    source,n=re.subn(r'<main id="home">',lambda m:m.group(0)+form,source,count=1)
    if n!=1: raise ValueError('No original shell')
    return source

def make_keys(full,shield):
    if full==shield or any(not 12<=len(x)<=128 for x in (full,shield)): raise ValueError('Use two different codes of 12–128 characters')
    result={}
    for role,code in [('full',full),('shield',shield)]:
        salt=secrets.token_bytes(32); digest=hashlib.pbkdf2_hmac('sha256',code.encode('utf-8'),salt,ROUNDS)
        result[role]={'salt':salt.hex(),'digest':digest.hex()}
    return result

def verify_key(keys,code):
    if not isinstance(code,str) or not 1<=len(code)<=128: return None
    matches=[]
    for role in ('full','shield'):
        k=keys[role];digest=hashlib.pbkdf2_hmac('sha256',code.encode('utf-8'),bytes.fromhex(k['salt']),ROUNDS)
        if hmac.compare_digest(digest,bytes.fromhex(k['digest'])): matches.append(role)
    return matches[0] if len(matches)==1 else None

def cookie_value(environ):
    try:
        c=SimpleCookie();c.load(environ.get('HTTP_COOKIE',''));return c[COOKIE].value if COOKIE in c else ''
    except Exception:return ''

def cookie(token='',clear=False):
    return COOKIE+'='+token+'; Path=/; Secure; HttpOnly; SameSite=Strict'+('; Max-Age=0' if clear else '')

def secure_origin(e):
    # Reverse proxy must preserve the browser Host. Accept only same-origin HTTPS
    # form/fetch requests; reject cross-origin or missing origin/referer.
    if e.get('HTTP_SEC_FETCH_SITE','') not in ('','same-origin','none'):return False
    try:
        origin=urlsplit(e.get('HTTP_ORIGIN') or e.get('HTTP_REFERER') or '')
        host=urlsplit('https://'+e.get('HTTP_HOST',''))
        return bool(origin.scheme=='https' and origin.hostname and host.hostname and origin.username is None and host.username is None and origin.hostname.lower()==host.hostname.lower() and (origin.port or 443)==(host.port or 443))
    except ValueError:return False

def reply(start,status,body=b'',headers=()):
    start(status,[('Content-Type','text/plain; charset=utf-8'),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Content-Length',str(len(body)))]+list(headers));return [body]

class Gate:
    def __init__(self,app,config,clock=time.monotonic):
        self.app=app;self.config=config;self.clock=clock;self.sessions={};self.lock=threading.Lock();self.attempts={};self.pending={};self.global_failures=[];self.verify_slots=threading.BoundedSemaphore(4)
        self.public=set(config['public_assets']);self.shield=set(config['shield_assets']);self.expected=tuple(config['cards'])
    def get_role(self,token):
        with self.lock:
            record=self.sessions.get(token)
            if record and record[1]>self.clock():return record[0]
            self.sessions.pop(token,None)
        return None
    def issue(self,role,old):
        with self.lock:
            self.sessions.pop(old,None);now=self.clock()
            self.sessions={k:v for k,v in self.sessions.items() if v[1]>now}
            if len(self.sessions)>=1024: raise RuntimeError('Session limit')
            token=secrets.token_urlsafe(32);self.sessions[token]=(role,now+LIFETIME);return token
    def drop(self,token):
        with self.lock:self.sessions.pop(token,None)
    def attempt(self,e):
        # REMOTE_ADDR only: untrusted forwarding headers cannot reset quotas.
        peer=e.get('REMOTE_ADDR') or 'unknown'
        if len(peer)>128:peer='unknown'
        with self.lock:
            now=self.clock()
            self.attempts={k:[t for t in v if now-t<60] for k,v in self.attempts.items()}
            self.attempts={k:v for k,v in self.attempts.items() if v}
            self.global_failures=[t for t in self.global_failures if now-t<60]
            if len(self.global_failures)+sum(self.pending.values())>=60:return None
            if len(self.attempts.get(peer,[]))+self.pending.get(peer,0)>=5:return None
            if not self.verify_slots.acquire(False):return None
            self.pending[peer]=self.pending.get(peer,0)+1
            return peer
    def finish_attempt(self,peer,valid):
        with self.lock:
            count=self.pending[peer]-1
            if count:self.pending[peer]=count
            else:self.pending.pop(peer,None)
            if not valid:
                now=self.clock()
                self.attempts.setdefault(peer,[]).append(now)
                self.global_failures.append(now)
            self.verify_slots.release()
    def login(self,e,start,token):
        if e.get('REQUEST_METHOD')!='POST':return reply(start,'405 Method Not Allowed')
        if not secure_origin(e):return reply(start,'403 Forbidden')
        if e.get('CONTENT_TYPE','').split(';')[0]!='application/x-www-form-urlencoded':return reply(start,'400 Bad Request')
        try:
            n=int(e.get('CONTENT_LENGTH','0'))
            if not 0<n<=MAX_BODY:raise ValueError()
            fields=parse_qs(e['wsgi.input'].read(n).decode('utf-8'),keep_blank_values=True,strict_parsing=True)
            if list(fields)!=['code'] or len(fields['code'])!=1:raise ValueError()
            code=fields['code'][0]
        except (ValueError,UnicodeError,KeyError):return reply(start,'400 Bad Request')
        if code=='':
            self.drop(token);return reply(start,'303 See Other',headers=[('Location','/'),('Set-Cookie',cookie(clear=True))])
        peer=self.attempt(e)
        if peer is None:return reply(start,'429 Too Many Requests',b'Try again later',headers=[('Retry-After','60')])
        role=None
        try:role=verify_key(self.config['keys'],code)
        finally:self.finish_attempt(peer,bool(role))
        if not role:
            self.drop(token);return reply(start,'303 See Other',headers=[('Location','/?access=denied'),('Set-Cookie',cookie(clear=True))])
        try:issued=self.issue(role,token)
        except RuntimeError:return reply(start,'503 Service Unavailable')
        return reply(start,'303 See Other',headers=[('Location','/'),('Set-Cookie',cookie(issued))])
    def home(self,e,start,role):
        # Obtain original rendered page; do not expose untransformed content on errors.
        env=dict(e);env['REQUEST_METHOD']='GET';env['QUERY_STRING']='';env['HTTP_ACCEPT_ENCODING']='identity'
        for k in ('HTTP_IF_NONE_MATCH','HTTP_IF_MODIFIED_SINCE','HTTP_RANGE','HTTP_IF_RANGE'):env.pop(k,None)
        captured=[];chunks=[]
        def capture(status,headers,exc_info=None):
            captured[:]=[status,headers];return chunks.append
        result=self.app(env,capture)
        try:
            size=0
            for b in result:
                size+=len(b)
                if size>4*1024*1024:raise ValueError('Home too large')
                chunks.append(b)
        finally:
            if hasattr(result,'close'):result.close()
        try:
            status,headers=captured;h={k.lower():v for k,v in headers}
            if not status.startswith('200 ') or not h.get('content-type','').startswith('text/html') or h.get('content-encoding'):raise ValueError('Unexpected home response')
            host=e.get('HTTP_HOST','')
            if not re.fullmatch(r'(?:[A-Za-z0-9.-]+|\[[0-9A-Fa-f:]+\])(?::[0-9]{1,5})?',host):raise ValueError('Invalid host')
            body=render_home(b''.join(chunks).decode('utf-8'),role,self.expected,e.get('QUERY_STRING')=='access=denied','https://'+host+LOGIN).encode('utf-8')
        except (ValueError,UnicodeError,KeyError):return reply(start,'503 Service Unavailable',b'Room access: homepage contract changed')
        headers=[(k,v) for k,v in headers if k.lower() not in ('content-length','etag','last-modified','content-md5','cache-control','content-security-policy','expires')]
        csp=h.get('content-security-policy',R23_CSP)
        # Preserve existing directives and permit only same-origin form submission.
        directives=[x.strip() for x in csp.split(';') if x.strip() and not x.strip().lower().startswith('form-action ')]
        directives.append("form-action 'self'")
        headers.extend([('Content-Length',str(len(body))),('Cache-Control','no-store'),('Content-Security-Policy','; '.join(directives))])
        start('200 OK',headers);return [body if e.get('REQUEST_METHOD')!='HEAD' else b'']
    def legacy_asset(self,e,start,url):
        entry=self.config.get('asset_overrides',{}).get(url)
        path=urlsplit(url).path
        mime=entry.get('mime') if isinstance(entry,dict) else None
        if not ((mime=='image/webp' and path.lower().endswith('.webp')) or (mime=='application/javascript' and path=='/static/portsec2-solar-r4/clock.js')) or not re.fullmatch(r'/static/[A-Za-z0-9_./-]+',path) or '..' in path:
            return reply(start,'503 Service Unavailable',b'Asset contract changed')
        # Delegate to the original application (including its checks), then
        # verify exact bytes before correcting only the legacy MIME header.
        env=dict(e);env['REQUEST_METHOD']='GET';env['HTTP_ACCEPT_ENCODING']='identity'
        for k in ('HTTP_IF_NONE_MATCH','HTTP_IF_MODIFIED_SINCE','HTTP_RANGE','HTTP_IF_RANGE','HTTP_IF_MATCH','HTTP_IF_UNMODIFIED_SINCE'):env.pop(k,None)
        captured=[];chunks=[]
        def capture(status,headers,exc_info=None):
            captured[:]=[status,headers];return chunks.append
        result=self.app(env,capture)
        try:
            size=0
            for b in result:
                size+=len(b)
                if size>8*1024*1024:raise ValueError()
                chunks.append(b)
            status,headers=captured;body=b''.join(chunks)
            if not status.startswith('200 ') or hashlib.sha256(body).hexdigest()!=entry['sha256']:raise ValueError()
        except (ValueError,KeyError):return reply(start,'503 Service Unavailable',b'Asset contract changed')
        finally:
            if hasattr(result,'close'):result.close()
        headers=[(k,v) for k,v in headers if k.lower() not in ('content-type','content-length','content-encoding','cache-control','etag','last-modified','expires','x-content-type-options')]
        headers.extend([('Content-Type',mime),('Content-Length',str(len(body))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff')])
        start('200 OK',headers);return [body if e.get('REQUEST_METHOD')!='HEAD' else b'']
    def __call__(self,e,start):
        path=e.get('PATH_INFO','');method=e.get('REQUEST_METHOD','GET').upper();token=cookie_value(e);role=self.get_role(token)
        if path==LOGIN:return self.login(e,start,token)
        if path in HOME and method in ('GET','HEAD'):
            if path not in self.config['home_paths']:return reply(start,'404 Not Found')
            return self.home(e,start,role)
        url=path+('?' + e['QUERY_STRING'] if e.get('QUERY_STRING') else '')
        asset=method in ('GET','HEAD') and (url in self.public or (role in ('shield','full') and url in self.shield))
        if path=='/health' and method in ('GET','HEAD'):return self.app(e,start)
        if not (asset or role=='full' or (role=='shield' and (path,'GET' if method=='HEAD' else method) in SHIELD)):
            return reply(start,'403 Forbidden',b'Access denied')
        if asset and url in self.config.get('asset_overrides',{}):return self.legacy_asset(e,start,url)
        if method not in ('GET','HEAD','OPTIONS') and not secure_origin(e):return reply(start,'403 Forbidden')
        # All original application checks still execute; no operation is implemented here.
        def no_cache(status,headers,exc_info=None):
            if not asset:headers=[(k,v) for k,v in headers if k.lower()!='cache-control']+[('Cache-Control','no-store')]
            return start(status,headers,exc_info)
        return self.app(e,no_cache)

def activate(app):
    with open('/etc/portsec-room-access-r1/keys.json','r',encoding='utf-8') as f:config=json.load(f)
    # Require the known restricted room and action endpoints to be registered.
    rules={r.rule:set(r.methods or ()) for r in app.url_map.iter_rules()}
    required={'/port-shield':{'GET','POST'},'/api/port-diagnostics':{'POST'},'/api/port-action-dry-run':{'POST'},'/api/port-action-execute':{'POST'}}
    if any(not m.issubset(rules.get(p,set())) for p,m in required.items()):raise RuntimeError('PORTSEC ROOM ACCESS: route contract changed')
    app.wsgi_app=Gate(app.wsgi_app,config)
