"""CampusFlow — institution-scoped Smart Queue. Python 3.10+, standard library."""
import os, re, time, sqlite3, secrets, hashlib, hmac, json, argparse, html, csv, io
from pathlib import Path
from contextlib import contextmanager
from urllib.parse import parse_qs, urlencode
from http.cookies import SimpleCookie
from wsgiref.simple_server import make_server, WSGIServer
from socketserver import ThreadingMixIn

ROOT=Path(__file__).resolve().parent
DB=Path(os.getenv('CAMPUSFLOW_DB',str(ROOT/'data'/'campusflow_v2.sqlite3')))
SECURE=os.getenv('CAMPUSFLOW_SECURE_COOKIE')=='1'
TTL=24*3600
class Error(Exception):
 def __init__(self,msg,status=400): self.msg=msg; self.status=status

def now(): return int(time.time())
def esc(v): return html.escape(str(v if v is not None else ''),quote=True)
def one(c,q,a=()): return c.execute(q,a).fetchone()
def allr(c,q,a=()): return c.execute(q,a).fetchall()
@contextmanager
def db(write=False):
 DB.parent.mkdir(parents=True,exist_ok=True); c=sqlite3.connect(DB,timeout=15,isolation_level=None); c.row_factory=sqlite3.Row
 c.execute('PRAGMA foreign_keys=ON'); c.execute('PRAGMA busy_timeout=15000')
 try:
  if write: c.execute('BEGIN IMMEDIATE')
  yield c
  if write: c.commit()
 except Exception:
  if write: c.rollback()
  raise
 finally: c.close()
def init():
 with db() as c:
  c.execute('PRAGMA journal_mode=WAL'); c.executescript('''
CREATE TABLE IF NOT EXISTS institutions(id INTEGER PRIMARY KEY,slug TEXT UNIQUE NOT NULL,name TEXT NOT NULL,location TEXT NOT NULL,announcement TEXT NOT NULL DEFAULT 'Welcome to Smart Queue. Please arrive when called.',enabled INTEGER NOT NULL DEFAULT 1,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS departments(id INTEGER PRIMARY KEY,org INTEGER NOT NULL REFERENCES institutions(id),name TEXT NOT NULL,prefix TEXT NOT NULL,location TEXT NOT NULL,duration INTEGER NOT NULL,capacity INTEGER NOT NULL,active INTEGER NOT NULL DEFAULT 1,archived INTEGER NOT NULL DEFAULT 0,seq INTEGER NOT NULL DEFAULT 0,UNIQUE(org,prefix));
CREATE TABLE IF NOT EXISTS counters(id INTEGER PRIMARY KEY,dept INTEGER NOT NULL REFERENCES departments(id),name TEXT NOT NULL,active INTEGER NOT NULL DEFAULT 1,archived INTEGER NOT NULL DEFAULT 0,UNIQUE(dept,name));
CREATE TABLE IF NOT EXISTS staff(id INTEGER PRIMARY KEY,org INTEGER NOT NULL REFERENCES institutions(id),username TEXT NOT NULL,pw TEXT NOT NULL,role TEXT NOT NULL CHECK(role IN ('admin','manager','operator')),dept INTEGER REFERENCES departments(id),counter INTEGER REFERENCES counters(id),active INTEGER NOT NULL DEFAULT 1,UNIQUE(org,username));
CREATE TABLE IF NOT EXISTS sessions(id TEXT PRIMARY KEY,csrf TEXT NOT NULL,staff INTEGER REFERENCES staff(id),expires INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS tokens(id INTEGER PRIMARY KEY,org INTEGER NOT NULL REFERENCES institutions(id),dept INTEGER NOT NULL REFERENCES departments(id),counter INTEGER REFERENCES counters(id),owner TEXT NOT NULL,code TEXT UNIQUE NOT NULL,number TEXT NOT NULL,purpose TEXT NOT NULL,free INTEGER NOT NULL,walk INTEGER NOT NULL,status TEXT NOT NULL CHECK(status IN ('waiting','serving','completed','cancelled','missed')),created INTEGER NOT NULL,started INTEGER,ended INTEGER,UNIQUE(dept,number));
CREATE UNIQUE INDEX IF NOT EXISTS one_active ON tokens(org,owner) WHERE status IN ('waiting','serving');
CREATE UNIQUE INDEX IF NOT EXISTS one_serving ON tokens(counter) WHERE status='serving';
CREATE TABLE IF NOT EXISTS audit(id INTEGER PRIMARY KEY,org INTEGER NOT NULL,actor TEXT NOT NULL,action TEXT NOT NULL,created INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS limits(key TEXT PRIMARY KEY,t INTEGER NOT NULL,n INTEGER NOT NULL);
''')
def pw_hash(p):
 s=secrets.token_hex(16); return s+':'+hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),600000).hex()
def verify(p,h):
 s,v=h.split(':'); return hmac.compare_digest(v,hashlib.pbkdf2_hmac('sha256',p.encode(),bytes.fromhex(s),600000).hex())
def txt(f,k,n=100,required=True):
 v=f.get(k,'').strip()
 if len(v)>n or (required and not v): raise Error('Please enter a valid '+k.replace('_',' ')+'.')
 return v
def num(f,k,a=1,b=500):
 try: v=int(f.get(k,'')); assert a<=v<=b; return v
 except (ValueError,AssertionError): raise Error(f'{k}: enter a number from {a} to {b}.')
def password(f):
 p=f.get('password','')
 if len(p)<12 or len(p)>200: raise Error('Use a password of 12–200 characters.')
 return p
def username(f):
 u=txt(f,'username',60).lower()
 if not re.fullmatch(r'[a-z0-9_.-]+',u): raise Error('Username: use letters, numbers, dots, hyphens or underscores.')
 return u
def rate(c,k,cap,sec):
 t=now(); r=one(c,'SELECT * FROM limits WHERE key=?',(k,))
 if r and t-r['t']<sec:
  if r['n']>=cap: raise Error('Too many requests. Try again later.',429)
  c.execute('UPDATE limits SET n=n+1 WHERE key=?',(k,))
 else: c.execute('INSERT INTO limits VALUES(?,?,1) ON CONFLICT(key) DO UPDATE SET t=excluded.t,n=1',(k,t))
def session(c,en):
 jar=SimpleCookie()
 try: jar.load(en.get('HTTP_COOKIE',''))
 except Exception: pass
 sid=jar['cf2'].value if 'cf2' in jar else ''
 r=one(c,'SELECT * FROM sessions WHERE id=? AND expires>?',(sid,now()))
 return (r,None) if r else new_session(c)
def new_session(c,uid=None):
 sid=secrets.token_urlsafe(32); c.execute('INSERT INTO sessions VALUES(?,?,?,?)',(sid,secrets.token_urlsafe(32),uid,now()+TTL)); return one(c,'SELECT * FROM sessions WHERE id=?',(sid,)),sid
def log(c,o,u,a): c.execute('INSERT INTO audit(org,actor,action,created) VALUES(?,?,?,?)',(o['id'],u['username'] if u else 'System',a,now()))
def dept(c,o,i):
 d=one(c,'SELECT * FROM departments WHERE id=? AND org=?',(i,o['id']))
 if not d: raise Error('Department not found.',404)
 return d
def counter(c,o,i):
 k=one(c,'SELECT k.*,d.org,d.name dept_name,d.active dept_active,d.archived dept_archived FROM counters k JOIN departments d ON d.id=k.dept WHERE k.id=? AND d.org=?',(i,o['id']))
 if not k: raise Error('Counter not found.',404)
 return k
def busy(c,d): return one(c,"SELECT count(*) n FROM tokens WHERE dept=? AND status IN ('waiting','serving')",(d,))['n']
def scope(u,k):
 if not u or (u['role']=='operator' and u['counter']!=k['id']) or (u['role']=='manager' and u['dept']!=k['dept']): raise Error('Not your assigned counter.',403)
def stats(c,o):
 return allr(c,'''SELECT d.*,(SELECT count(*) FROM counters k WHERE k.dept=d.id AND k.active=1 AND k.archived=0) opens,(SELECT count(*) FROM tokens t WHERE t.dept=d.id AND t.status='waiting') waiting,(SELECT count(*) FROM tokens t WHERE t.dept=d.id AND t.status='serving') serving,(SELECT count(*) FROM tokens t WHERE t.dept=d.id AND t.status='completed') completed FROM departments d WHERE org=? ORDER BY archived,name''',(o['id'],))
def wait(c,d,ahead):
 # Workload estimate; current service residual approximated with observed elapsed time.
 ks=allr(c,'SELECT id FROM counters WHERE dept=? AND active=1 AND archived=0',(d['id'],));
 if not ks or not d['active'] or d['archived']: return None
 recent=allr(c,"SELECT started,ended FROM tokens WHERE dept=? AND status='completed' AND started IS NOT NULL AND ended>started ORDER BY id DESC LIMIT 20",(d['id'],))
 durations=[max(1,(x['ended']-x['started'])/60) for x in recent]
 avg=sum(durations)/len(durations) if len(durations)>=5 else d['duration']
 loads=[]
 for k in ks:
  t=one(c,"SELECT started FROM tokens WHERE counter=? AND status='serving'",(k['id'],)); loads.append(max(0.5,avg-(now()-t['started'])/60) if t else 0)
 for _ in range(ahead): i=min(range(len(loads)),key=loads.__getitem__); loads[i]+=avg
 return round(min(loads))
def fmt(n): return 'Paused' if n is None else f'{n} min'
def stamp(t): return time.strftime('%d %b, %H:%M',time.localtime(t)) if t else '—'
def field(label,name,typ='text',value='',extra=''):
 return f'<label>{esc(label)}<input name="{name}" type="{typ}" value="{esc(value)}" {extra}></label>'
def sel(label,name,items,selected=None):
 return f'<label>{esc(label)}<select name="{name}">'+''.join(f'<option value="{esc(v)}"'+(' selected' if str(v)==str(selected) else '')+f'>{esc(t)}</option>' for v,t in items)+'</select></label>'
def hidden(n,v): return f'<input type="hidden" name="{n}" value="{esc(v)}">'
def btn(t,cls='primary'): return f'<button class="{cls}" type="submit">{esc(t)}</button>'
def form(s,action,content,cls='form'):
 return f'<form method="post" class="{cls}">{hidden("csrf",s["csrf"])}{hidden("action",action)}{content}</form>'
def card(title,body,sub=''): return f'<section class="card"><div class="section-title"><h2>{esc(title)}</h2><p>{esc(sub)}</p></div>{body}</section>'
def link(url,t,cls='ghost'): return f'<a class="{cls}" href="{esc(url)}">{esc(t)}</a>'
def badge(t): return f'<span class="badge {"good" if t in ("Active","Open","serving","completed") else ""}">{esc(t)}</span>'
def metric(n,t): return f'<div class="metric"><small>{esc(t)}</small><strong>{esc(n)}</strong></div>'
def layout(title,body,o=None,u=None,s=None,msg='',error=False):
 base='/i/'+o['slug'] if o else ''; brand=esc(o['name']) if o else 'Institution workspace'
 nav=link('/','Home')
 if o:
  nav+=link(base+'/student','Get token')+link(base+'/display','Live board')
  if u: nav+=link(base+('/admin' if u['role']=='admin' else '/department' if u['role']=='manager' else '/counter'),'Workspace')+form(s,'logout',btn('Sign out','ghost'),'inline')
  else: nav+=link(base+'/login','Staff login')
 else: nav+=link('/signup','Institution signup','primary')
 return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>{esc(title)} | CampusFlow</title><link rel="stylesheet" href="/static/style.css"><script src="/static/app.js" defer></script></head><body><header><div class="nav"><a href="/" class="brand"><span class="mark">C<span>↗</span></span><span>CampusFlow<small>{brand}</small></span></a><nav>{nav}</nav></div></header><main>{f'<div class="notice {"error" if error else ""}" role="status">{esc(msg)}</div>' if msg else ''}{body}</main><footer><b>CampusFlow</b> · Team Genisis · Smart Campus Innovation <span>Independent pilot · Not an official university service unless approved.</span></footer></body></html>'''
def hero(k,h,p,actions=''): return f'<section class="hero"><div><span class="eyebrow">{esc(k)}</span><h1>{esc(h)}</h1><p>{esc(p)}</p><div class="actions">{actions}</div></div><div class="hero-art" aria-hidden="true"><div class="orbit"></div><div class="ticket-art"><small>SMART QUEUE / LIVE</small><strong>Q<span>↗</span></strong><div>YOUR TURN. YOUR TIME.</div></div></div></section>'
def dept_options(ds): return [(d['id'],d['name']) for d in ds if not d['archived']]
def home(c,s,page):
 if page=='signup':
  body=hero('01 / Create institution','Your campus, your queue.','Create an independent workspace. You will become its first administrator.')+card('Institution signup',form(s,'signup',field('Institution name','name',extra='required maxlength="100"')+field('Campus / city','location',extra='required maxlength="100"')+field('Workspace URL name','slug',extra='required pattern="[a-z0-9-]{3,40}" placeholder="e.g. ies-bhopal"')+field('Admin username','username',extra='required')+field('Admin password (12+ characters)','password','password',extra='required minlength="12" autocomplete="new-password"')+field('Confirm password','confirm','password',extra='required minlength="12"')+'<label class="check"><input type="checkbox" name="agree" required> I understand this is a self-created pilot workspace, not verified institutional affiliation.</label>'+btn('Create institution workspace')),'No student information required. Use only an authorized institutional name for actual deployment.')
 else:
  body=hero('TEAM GENISIS / SMART CAMPUS','Less waiting. More learning.','A connected queue platform for institutions. Get a digital token, follow your turn and manage counters from one workspace.',link('/signup','Register an institution','primary')+link('#workspaces','Open a campus'))
  body+='<div class="grid three">'+''.join(card(t,f'<p>{esc(d)}</p>') for t,d in [('01 · Students','No account needed. Get a token and a private tracking link.'),('02 · Staff','Call the next visitor, manage service and update the live board.'),('03 · Administration','Set up departments and counters, issue staff accounts and control bookings.')])+'</div><section id="workspaces"><h2>Institution workspaces</h2><p class="muted">Self-registered, not independently verified.</p><div class="grid two">'
  for o in allr(c,'SELECT * FROM institutions ORDER BY name LIMIT 100'):
   base='/i/'+o['slug']; body+=card(o['name'],f'<p>{esc(o["location"])}</p><div class="actions">'+link(base+'/student','Student access','primary')+link(base+'/login','Staff login')+'</div>')
  body+='</div></section>'
 return body
def student(c,o,s):
 base='/i/'+o['slug']; ds=[d for d in stats(c,o) if d['active'] and not d['archived']]; t=one(c,'SELECT * FROM tokens WHERE org=? AND owner=? ORDER BY id DESC LIMIT 1',(o['id'],s['id']))
 body=hero('STUDENT ACCESS / NO LOGIN','Your time belongs to you.','Choose a department, get your token and follow the queue from anywhere.',link(base+'/display','View live board'))
 body+=f'<div class="notice">{esc(o["announcement"])}</div><div class="grid three" data-live>'+''.join(card(d['name'],f'<div class="metrics">{metric(d["waiting"],"Waiting")}{metric(fmt(wait(c,d,d["waiting"])),"Est. wait")}</div><p>{esc(d["location"])} · {d["opens"]} open counters</p>'+badge('Open' if d['opens'] and o['enabled'] else 'Paused')) for d in ds)+'</div>'
 if t and t['status'] in ('waiting','serving'): body+=card('Your active token',link(base+'/track/'+t['code'],'Open private tracking page','primary'))
 elif o['enabled'] and any(d['opens'] for d in ds):
  body+=card('Generate digital token',form(s,'join',sel('Department / service','dept',[(d['id'],d['name']) for d in ds if d['opens']])+sel('Purpose of visit','purpose',[(x,x) for x in ('General enquiry','Document submission','Document verification','Correction request','Collect document','Other service')])+field('Available free time (minutes)','free','number',30,'min="5" max="180" required')+field('Walking time to counter (minutes)','walk','number',5,'min="0" max="60" required')+'<p class="muted">No name, Scholar ID, phone number or documents needed. Your private tracking link is the key to your token.</p>'+btn('Generate my token')),'Choose your service and free period. Estimates are advisory.')
 else: body+=card('Booking unavailable','<p>Ask the institution administrator to open a department and counter, or resume booking.</p>')
 if t: body+=card('Last token',link(base+'/track/'+t['code'],t['number']+' · '+t['status']))
 body+=card('Already have a token?',form(s,'find',field('Private tracking code','code',extra='required placeholder="Code from your token receipt"')+btn('Track token')))
 return body
def track(c,o,s,t):
 d=dept(c,o,t['dept']); base='/i/'+o['slug']; k=one(c,'SELECT name FROM counters WHERE id=?',(t['counter'],)) if t['counter'] else None
 a=one(c,"SELECT count(*) n FROM tokens WHERE dept=? AND status='waiting' AND id<?",(d['id'],t['id']))['n'] if t['status']=='waiting' else 0
 w=wait(c,d,a) if t['status']=='waiting' else 0; total=None if w is None else max(w,t['walk'])+d['duration']; status=t['status']; message={'waiting':'Stay nearby and check your live position.','serving':'It is your turn. Please go to the assigned counter.','completed':'Your service has been completed.','missed':'Your turn was missed. You may request a new token.','cancelled':'Your token was cancelled.'}[status]
 body=f'<section class="ticket" data-live><div class="eyebrow">DIGITAL TOKEN · {esc(d["name"])}</div><div class="number">{esc(t["number"])}</div>{badge(status)}<h2>{esc(message)}</h2><div class="metrics">{metric(a,"Waiting ahead")}{metric(fmt(w),"Estimated wait")}{metric(k["name"] if k else "Not assigned","Counter")}</div><p>{esc(d["location"])} · {esc(t["purpose"])}</p><div class="advisor"><b>Smart Visit Advisor</b><p>{esc("Counter unavailable." if total is None else (f"Estimated visit: {total} min. Fits your {t['free']} min free window." if total<=t['free'] else f"Estimated visit: {total} min. Consider a later slot."))}</p></div></section>'
 body+=card('Private tracking receipt',f'<p class="muted">Save this code or copy the page link. Anyone with this private code can view or cancel this token. Do not post it publicly.</p><div class="code" id="tracking-code">{esc(t["code"])}</div><div class="actions"><button type="button" class="ghost" id="copy-link">Copy tracking link</button>'+link(base+'/student','Back to student portal')+'</div>')
 if status=='waiting': body+=form(s,'cancel',hidden('code',t['code'])+btn('Cancel my token','danger'),'inline')
 return body
def display(c,o):
 b='<section class="board" data-live><span class="eyebrow">LIVE TOKEN BOARD</span><h1>'+esc(o['name'])+'</h1><div class="grid two">'
 for d in stats(c,o):
  if d['archived'] or not d['active']: continue
  ts=allr(c,"SELECT t.number,k.name FROM tokens t JOIN counters k ON k.id=t.counter WHERE t.dept=? AND t.status='serving' ORDER BY k.name",(d['id'],)); nxt=one(c,"SELECT number FROM tokens WHERE dept=? AND status='waiting' ORDER BY id LIMIT 1",(d['id'],))
  b+=card(d['name'],''.join(f'<div class="serving"><strong>{esc(t["number"])}</strong><span>{esc(t["name"])}</span></div>' for t in ts) or '<p>No token currently called.</p>',f'Next: {nxt["number"] if nxt else "—"} · {d["waiting"]} waiting')
 return b+'</div></section><button type="button" class="primary" id="fullscreen">Full screen</button>'
def workspace(c,o,u,s,page):
 if page=='admin' and u['role']!='admin': raise Error('Administrator access required.',403)
 if page=='department' and u['role'] not in ('admin','manager'): raise Error('Department manager access required.',403)
 base='/i/'+o['slug']; ds=stats(c,o); ks=allr(c,'SELECT k.*,d.name dept_name FROM counters k JOIN departments d ON d.id=k.dept WHERE d.org=? ORDER BY d.name,k.name',(o['id'],)); ds=[d for d in ds if u['role']=='admin' or u['dept']==d['id'] or any(k['id']==u['counter'] and k['dept']==d['id'] for k in ks)]; ks=[k for k in ks if u['role']=='admin' or (u['role']=='manager' and u['dept']==k['dept']) or u['counter']==k['id']]
 b=f'<div class="page-heading"><div><span class="eyebrow">{esc(u["role"].upper())} WORKSPACE</span><h1>{esc("Control centre" if page=="admin" else "Counter operations" if page=="counter" else "Department operations")}</h1><p>Signed in as {esc(u["username"])}</p></div><div class="actions">{link(base+"/student","Student link")}{link(base+"/display","Live board")}</div></div>'
 if page=='admin': b+='<div class="tabs">'+''.join(link('#'+i,t) for i,t in [('overview','Overview'),('departments','Departments'),('counters','Counters'),('staff','Staff'),('settings','Settings'),('audit','Audit')])+'</div>'
 b+='<section id="overview" data-live><div class="metrics">'+metric(sum(d['waiting'] for d in ds),'Waiting')+metric(sum(d['serving'] for d in ds),'Serving')+metric(sum(d['completed'] for d in ds),'Completed · all time')+metric(sum(d['opens'] for d in ds if d['active'] and not d['archived']),'Open counters')+'</div></section>'
 b+='<h2>Operate counters</h2><div class="grid two">'
 for k in ks:
  if k['archived']: continue
  t=one(c,"SELECT number,purpose FROM tokens WHERE counter=? AND status='serving'",(k['id'],)); nxt=one(c,"SELECT number FROM tokens WHERE dept=? AND status='waiting' ORDER BY id LIMIT 1",(k['dept'],));
  controls=''.join(form(s,'operate',hidden('id',k['id'])+hidden('op',a)+btn(label,cl),'inline') for a,label,cl in [('next','Call next','primary'),('complete','Complete','ghost'),('missed','Mark missed','ghost'),('pause' if k['active'] else 'resume','Pause' if k['active'] else 'Resume','ghost')]);
  b+=card(k['dept_name']+' / '+k['name'],f'<div data-live><div class="serving"><strong>{esc(t["number"] if t else "—")}</strong>{badge("Open" if k["active"] else "Paused")}</div><p>Now serving: {esc(t["purpose"] if t else "None")} · Next: {esc(nxt["number"] if nxt else "—")}</p></div><div class="actions">{controls}</div>')
 b+='</div><h2>Recent queue activity</h2><div class="table-wrap" data-live><table><thead><tr><th>Token</th><th>Service</th><th>Purpose</th><th>Status</th><th>Created</th></tr></thead><tbody>'
 ids=[d['id'] for d in ds]
 for t in allr(c,'SELECT t.*,d.name FROM tokens t JOIN departments d ON d.id=t.dept WHERE t.org=? ORDER BY t.id DESC LIMIT 300',(o['id'],)):
  if t['dept'] in ids: b+=f'<tr><td>{esc(t["number"])}</td><td>{esc(t["name"])}</td><td>{esc(t["purpose"])}</td><td>{badge(t["status"])}</td><td>{esc(stamp(t["created"]))}</td></tr>'
 b+='</tbody></table></div>'
 if page!='admin': return b
 b+='<div id="departments"><h2>Departments</h2></div>'+card('Add department',form(s,'department_save',field('Department name','name',extra='required')+field('Token prefix','prefix',extra='required maxlength="8"')+field('Location','location',extra='required')+field('Average minutes','duration','number',5,'min="1" max="120" required')+field('Max waiting','capacity','number',60,'min="1" max="500" required')+btn('Add department')))
 b+='<div class="grid two">'
 for d in ds:
  b+=card(d['name'],badge('Archived' if d['archived'] else 'Active' if d['active'] else 'Paused')+form(s,'department_save',hidden('id',d['id'])+field('Department name','name',value=d['name'],extra='required')+field('Token prefix','prefix',value=d['prefix'],extra='required maxlength="8"')+field('Location','location',value=d['location'],extra='required')+field('Average minutes','duration','number',d['duration'],'min="1" max="120"')+field('Max waiting','capacity','number',d['capacity'],'min="1" max="500"')+btn('Save changes'))+'<div class="actions">'+form(s,'department_state',hidden('id',d['id'])+hidden('op','restore' if d['archived'] else 'archive')+btn('Restore' if d['archived'] else 'Delete / archive','danger'),'inline')+(form(s,'department_state',hidden('id',d['id'])+hidden('op','pause' if d['active'] else 'resume')+btn('Pause' if d['active'] else 'Resume','ghost'),'inline') if not d['archived'] else '')+form(s,'department_delete',hidden('id',d['id'])+btn('Delete unused permanently','danger'),'inline')+'</div>','Archive preserves records; permanent deletion only for unused departments.')
 b+='</div><div id="counters"><h2>Counters</h2></div>'+card('Add counter',form(s,'counter_save',sel('Department','dept',dept_options(ds))+field('Counter name','name',extra='required')+btn('Add counter')))
 b+='<div class="grid two">'
 for k in ks:
  b+=card(k['dept_name']+' / '+k['name'],badge('Archived' if k['archived'] else 'Open' if k['active'] else 'Paused')+form(s,'counter_save',hidden('id',k['id'])+field('Counter name','name',value=k['name'],extra='required')+btn('Rename'))+'<div class="actions">'+form(s,'counter_state',hidden('id',k['id'])+hidden('op','restore' if k['archived'] else 'archive')+btn('Restore' if k['archived'] else 'Delete / archive','danger'),'inline')+form(s,'counter_delete',hidden('id',k['id'])+btn('Delete unused permanently','danger'),'inline')+'</div>')
 b+='</div><div id="staff"><h2>Staff accounts</h2></div>'+card('Issue staff account',form(s,'staff_add',field('Username','username',extra='required')+field('Password (12+ characters)','password','password',extra='required minlength="12" autocomplete="new-password"')+sel('Role','role',[('operator','Counter operator'),('manager','Department manager'),('admin','Institution administrator')])+sel('Assigned department (manager)','dept',[('', 'Not applicable')]+dept_options(ds))+sel('Assigned counter (operator)','counter',[('', 'Not applicable')]+[(k['id'],k['dept_name']+' / '+k['name']) for k in ks if not k['archived']])+btn('Create staff account')))
 b+='<div class="grid two">'
 for x in allr(c,'SELECT id,username,role,active FROM staff WHERE org=? ORDER BY id',(o['id'],)):
  b+=card(x['username'],badge('Active' if x['active'] else 'Disabled')+f'<p>{esc(x["role"])}</p>'+(form(s,'staff_state',hidden('id',x['id'])+hidden('active',0 if x['active'] else 1)+btn('Disable' if x['active'] else 'Enable','ghost'),'inline')+form(s,'staff_password',hidden('id',x['id'])+field('New password','password','password',extra='required minlength="12" autocomplete="new-password"')+btn('Reset password','ghost')) if x['id']!=u['id'] else '<p>Current account</p>'))
 b+='</div><div id="settings"><h2>Settings</h2></div>'+card('Institution settings',form(s,'settings',field('Institution display name','name',value=o['name'],extra='required')+field('Campus / city','location',value=o['location'],extra='required')+field('Announcement','announcement',value=o['announcement'],extra='maxlength="500"')+f'<label class="check"><input type="checkbox" name="enabled" {"checked" if o["enabled"] else ""}> Accept new Smart Queue tokens</label>'+btn('Save settings')))+card('Module visibility','<p>Smart Queue is implemented. Navigation, SAC, Store, Appointments and other CampusFlow modules are not yet built and remain hidden.</p>')
 b+='<div id="audit"><h2>Audit and reports</h2></div>'+card('Reports',link(base+'/export','Export queue CSV','primary')+'<p class="muted">No private tracking codes are exported.</p>')+card('Recent staff actions','<div class="table-wrap"><table><tr><th>Actor</th><th>Action</th><th>Time</th></tr>'+''.join(f'<tr><td>{esc(x["actor"])}</td><td>{esc(x["action"])}</td><td>{esc(stamp(x["created"]))}</td></tr>' for x in allr(c,'SELECT * FROM audit WHERE org=? ORDER BY id DESC LIMIT 50',(o['id'],)))+'</table></div>')
 return b
def student(c,s,o,query):
 base='/i/'+o['slug']; ds=stats(c,o); code=query.get('track',''); t=one(c,'SELECT * FROM tokens WHERE org=? AND code=?',(o['id'],code)) if code else one(c,'SELECT * FROM tokens WHERE org=? AND owner=? ORDER BY id DESC LIMIT 1',(o['id'],s['id']))
 body=hero('STUDENT ACCESS / NO LOGIN','Your turn. Your time.',o['announcement'],link(base+'/display','View live board'))
 if t:
  d=dept(c,o,t['dept']); ahead=one(c,"SELECT count(*) n FROM tokens WHERE dept=? AND status='waiting' AND id<?",(d['id'],t['id']))['n']; eta=wait(c,d,ahead) if t['status']=='waiting' else 0; k=counter(c,o,t['counter']) if t['counter'] else None
  tracking=base+'/student?'+urlencode({'track':t['code']}); visit=None if eta is None else eta+d['duration']+t['walk']; status=t['status']; advice='Counter paused. Check again later.' if visit is None else ('Estimated visit fits your free time.' if visit<=t['free'] else 'Estimated visit may exceed your free time.')
  content=f'<div class="token"><small>YOUR DIGITAL TOKEN</small><strong>{esc(t["number"])}</strong>{badge(status)}<p>{esc(d["name"])} · {esc(d["location"])}</p></div><div class="grid three">{metric(ahead if status=="waiting" else 0,"Waiting ahead")}{metric(fmt(eta),"Estimated wait")}{metric(k["name"] if k else "Pending","Counter")}</div>'
  if status=='serving': content+='<div class="notice">Your turn! Please proceed to the assigned counter.</div>'
  if status=='waiting': content+=f'<p>{esc(advice)} Estimated total visit: {fmt(visit)}. Estimates are not guarantees.</p>'
  content+=f'<p class="muted">Save this private tracking link. Anyone with it can view your token status.</p><input readonly value="{esc(tracking)}" class="track-link"><button type="button" class="ghost copy">Copy tracking link</button>'
  if status=='waiting' and t['owner']==s['id']: content+=form(s,'cancel',hidden('id',t['id'])+btn('Cancel my token','danger'),'inline')
  body+=card('Live token tracking',f'<div data-live="token">{content}</div>')
 if not t or t['status'] not in ('waiting','serving'):
  opts=[(d['id'],f"{d['name']} · {fmt(wait(c,d,d['waiting']))} wait") for d in ds if d['active'] and not d['archived'] and d['opens'] and d['waiting']<d['capacity']]
  if o['enabled'] and opts: body+=card('Request a digital token',form(s,'join',sel('Department / service','dept',opts)+sel('Visit purpose','purpose',[(x,x) for x in ['General assistance','Document submission','Document collection','Correction request','Verification','Other']])+field('Available free time (minutes)','free','number',30,'min="5" max="240" required')+field('Travel time to counter (minutes)','walk','number',5,'min="0" max="60" required')+'<p class="muted">No name, phone number or Scholar ID needed. One active token per browser session per institution.</p>'+btn('Generate my token')))
  else: body+=card('Booking unavailable','<p>No accepting service counters at present. Please check the live board.</p>')
 body+='<h2>Service availability</h2><div class="grid three" data-live="services">'+''.join(card(d['name'],f'<p>{esc(d["location"])}</p>{badge("Open" if d["opens"] else "Paused")}<div class="grid two">{metric(d["waiting"],"Waiting")}{metric(fmt(wait(c,d,d["waiting"])),"Estimated wait")}</div>') for d in ds if d['active'] and not d['archived'])+'</div>'
 return body

def display(c,o):
 ts=allr(c,"SELECT t.number,d.name,k.name counter FROM tokens t JOIN departments d ON d.id=t.dept JOIN counters k ON k.id=t.counter WHERE t.org=? AND t.status='serving' ORDER BY t.started",(o['id'],)); ds=stats(c,o)
 return hero('LIVE CAMPUS BOARD','Now serving','Watch the live board for your token. No personal details are displayed.')+'<div data-live="board"><div class="grid two">'+(''.join(card(t['name'],f'<div class="token"><small>NOW SERVING</small><strong>{esc(t["number"])}</strong><p>{esc(t["counter"])}</p></div>') for t in ts) or card('Waiting for next call','<p>No token is currently being served.</p>'))+'</div><div class="grid three">'+''.join(card(d['name'],metric(d['waiting'],'Waiting')+metric(fmt(wait(c,d,d['waiting'])),'Estimated wait')) for d in ds if d['active'] and not d['archived'])+'</div></div>'
def admin(c,s,o,u):
 base='/i/'+o['slug']; ds=stats(c,o); ks=allr(c,'SELECT k.*,d.name dept_name FROM counters k JOIN departments d ON d.id=k.dept WHERE d.org=? ORDER BY k.archived,d.name,k.name',(o['id'],)); users=allr(c,'SELECT * FROM staff WHERE org=? ORDER BY id',(o['id'],)); ts=allr(c,'SELECT t.*,d.name dept_name FROM tokens t JOIN departments d ON d.id=t.dept WHERE t.org=? ORDER BY t.id DESC LIMIT 100',(o['id'],)); opts=dept_options(ds)
 body=hero('ADMIN / CONTROL CENTRE','Manage your campus.',o['name']+' · '+o['location'],link(base+'/student','Student portal','primary')+link(base+'/counter','Counter workspace')+link(base+'/display','Public board'))
 body+='<div class="grid four" data-live="metrics">'+metric(sum(not d['archived'] for d in ds),'Departments')+metric(sum(k['active'] and not k['archived'] for k in ks),'Open counters')+metric(sum(d['waiting'] for d in ds),'Waiting now')+metric(sum(d['completed'] for d in ds),'Completed total')+'</div><div class="tabs">'+''.join(link('#'+x.lower(),x) for x in ['Departments','Counters','Staff','Settings','Reports'])+'</div>'
 body+='<section id="departments"><h2>Departments</h2>'+card('Add department',form(s,'add_dept',field('Department name','name',extra='required')+field('Token prefix','prefix',extra='required maxlength="8"')+field('Location','location',extra='required')+field('Average service minutes','duration','number',5,'min="1" max="120" required')+field('Maximum waiting tokens','capacity','number',60,'min="1" max="500" required')+btn('Add department'),'Create a service first, then assign a counter.') )+'<div class="grid two">'
 for d in ds:
  body+=card(d['name'],badge('Archived' if d['archived'] else 'Active' if d['active'] else 'Paused')+form(s,'edit_dept',hidden('id',d['id'])+field('Name','name',value=d['name'],extra='required')+field('Location','location',value=d['location'],extra='required')+field('Average minutes','duration','number',d['duration'],'min="1" max="120" required')+field('Capacity','capacity','number',d['capacity'],'min="1" max="500" required')+btn('Save changes'))+f'<p class="muted">Prefix: {esc(d["prefix"])} · Waiting: {d["waiting"]}</p><div class="actions">'+form(s,'dept_state',hidden('id',d['id'])+hidden('state','restore' if d['archived'] else 'pause' if d['active'] else 'restore')+btn('Restore / publish' if d['archived'] or not d['active'] else 'Pause','ghost'),'inline')+('' if d['archived'] else form(s,'dept_state',hidden('id',d['id'])+hidden('state','archive')+btn('Archive','ghost'),'inline'))+form(s,'delete_dept',hidden('id',d['id'])+btn('Delete unused','danger'),'inline confirm')+'</div>')
 body+='</div></section><section id="counters"><h2>Counters</h2>'
 if opts: body+=card('Add counter',form(s,'add_counter',sel('Department','dept',opts)+field('Counter name','name',extra='required')+btn('Create counter')))
 body+='<div class="grid two">'
 for k in ks:
  body+=card(k['dept_name']+' / '+k['name'],badge('Archived' if k['archived'] else 'Open' if k['active'] else 'Paused')+form(s,'edit_counter',hidden('id',k['id'])+field('Counter name','name',value=k['name'],extra='required')+btn('Save name'))+'<div class="actions">'+form(s,'counter_state',hidden('id',k['id'])+hidden('state','restore' if k['archived'] or not k['active'] else 'pause')+btn('Restore / open' if k['archived'] or not k['active'] else 'Pause','ghost'),'inline')+('' if k['archived'] else form(s,'counter_state',hidden('id',k['id'])+hidden('state','archive')+btn('Archive','ghost'),'inline'))+form(s,'delete_counter',hidden('id',k['id'])+btn('Delete unused','danger'),'inline confirm')+'</div>')
 body+='</div></section><section id="staff"><h2>Staff accounts</h2>'
 if opts: body+=card('Create staff account',form(s,'add_staff',field('Username','username',extra='required')+field('Password (12+ characters)','password','password',extra='required minlength="12" autocomplete="new-password"')+sel('Role','role',[('manager','Department manager'),('operator','Counter operator')])+sel('Department (manager)','dept',opts)+sel('Counter (operator)','counter',[(k['id'],k['dept_name']+' / '+k['name']) for k in ks if not k['archived']])+btn('Issue staff account'),'Only the assignment relevant to the chosen role is used.') )
 for x in users:
  if x['role']=='admin': continue
  body+=card(x['username']+' · '+x['role'],badge('Active' if x['active'] else 'Disabled')+form(s,'staff_password',hidden('id',x['id'])+field('New password','password','password',extra='required minlength="12" autocomplete="new-password"')+btn('Reset password','ghost'))+form(s,'staff_state',hidden('id',x['id'])+btn('Disable account' if x['active'] else 'Enable account','ghost'),'inline'))
 body+='</section><section id="settings"><h2>Settings</h2>'+card('Institution settings',form(s,'settings',field('Institution name','name',value=o['name'],extra='required')+field('Location','location',value=o['location'],extra='required')+field('Public announcement','announcement',value=o['announcement'],extra='required maxlength="500"')+f'<label class="check"><input type="checkbox" name="enabled" {"checked" if o["enabled"] else ""}> Accept new Smart Queue bookings</label>'+btn('Save settings')) )+'</section>'
 body+='<section id="reports"><h2>Reports & audit</h2>'+link(base+'/export','Download token CSV','primary')+'<div class="table-wrap" data-live="reports"><table><thead><tr><th>Token</th><th>Department</th><th>Purpose</th><th>Status</th><th>Created</th></tr></thead><tbody>'+''.join(f'<tr><td>{esc(t["number"])}</td><td>{esc(t["dept_name"])}</td><td>{esc(t["purpose"])}</td><td>{badge(t["status"])}</td><td>{stamp(t["created"])}</td></tr>' for t in ts)+'</tbody></table></div>'+card('Recent admin activity',''.join(f'<p>{esc(x["actor"])} · {esc(x["action"])} <small>{stamp(x["created"])}</small></p>' for x in allr(c,'SELECT * FROM audit WHERE org=? ORDER BY id DESC LIMIT 20',(o['id'],))))+'</section>'
 return body

def operator(c,s,o,u):
 ks=allr(c,'SELECT k.*,d.name dept_name FROM counters k JOIN departments d ON d.id=k.dept WHERE d.org=? AND d.archived=0 AND k.archived=0',(o['id'],)); ks=[k for k in ks if u['role']=='admin' or (u['role']=='manager' and u['dept']==k['dept']) or (u['role']=='operator' and u['counter']==k['id'])]
 body=hero('STAFF / LIVE OPERATIONS','Keep the queue moving.', 'Call tokens in arrival order. Complete or mark missed before calling another.')
 for k in ks:
  t=one(c,"SELECT * FROM tokens WHERE counter=? AND status='serving'",(k['id'],)); waiting=allr(c,"SELECT * FROM tokens WHERE dept=? AND status='waiting' ORDER BY id LIMIT 20",(k['dept'],)); d=dept(c,o,k['dept']); content=f'<div data-live="counter-{k["id"]}"><div class="token"><small>NOW SERVING</small><strong>{esc(t["number"] if t else "—")}</strong><p>{esc(t["purpose"] if t else "Ready for next visitor")}</p></div>{badge("Open" if k["active"] else "Paused")}<div class="grid two">{metric(len(waiting) if len(waiting)<20 else "20+","Waiting")}{metric(fmt(wait(c,d,len(waiting))),"Estimated wait")}</div></div><div class="actions">'
  for a,label in [('next','Call next'),('complete','Complete service'),('missed','Mark missed'),('pause' if k['active'] else 'resume','Pause counter' if k['active'] else 'Resume counter')]: content+=form(s,'operate',hidden('id',k['id'])+hidden('op',a)+btn(label,'primary' if a=='next' else 'ghost'),'inline')
  content+='</div><div data-live="list-'+str(k['id'])+'"><h3>Next in line</h3>'+''.join(f'<p>{esc(x["number"])} · {esc(x["purpose"])}</p>' for x in waiting[:8])+'</div>'; body+=card(k['dept_name']+' / '+k['name'],content)
 if not ks: body+=card('No assigned counters','<p>Ask your institution administrator to assign a counter.</p>')
 return body
def act(c,s,o,u,f):
 a=f.get('action'); base='/i/'+o['slug'] if o else ''; sid=None
 if a=='signup' and not o:
  slug=txt(f,'slug',40); p=password(f); name=username(f)
  if not re.fullmatch('[a-z0-9-]{3,40}',slug) or p!=f.get('confirm') or not f.get('agree'): raise Error('Check workspace URL, password confirmation and agreement.')
  oid=c.execute('INSERT INTO institutions(slug,name,location,created) VALUES(?,?,?,?)',(slug,txt(f,'name'),txt(f,'location'),now())).lastrowid
  uid=c.execute("INSERT INTO staff(org,username,pw,role) VALUES(?,?,?,'admin')",(oid,name,pw_hash(p))).lastrowid
  _,sid=new_session(c,uid); return '/i/'+slug+'/admin',sid
 if not o: raise Error('Institution required.')
 if a=='login':
  x=one(c,'SELECT * FROM staff WHERE org=? AND username=? AND active=1',(o['id'],username(f)))
  if not x or not verify(f.get('password','')[:200],x['pw']): raise Error('Invalid username or password.',401)
  _,sid=new_session(c,x['id']); return base+{'admin':'/admin','manager':'/department','operator':'/counter'}[x['role']],sid
 if a=='logout':
  c.execute('DELETE FROM sessions WHERE id=?',(s['id'],)); _,sid=new_session(c); return base+'/student',sid
 if a=='join':
  d=dept(c,o,num(f,'dept',1,2**31-1)); purpose=txt(f,'purpose',40)
  if purpose not in ['General assistance','Document submission','Document collection','Correction request','Verification','Other']: raise Error('Invalid visit purpose.')
  if not o['enabled'] or not d['active'] or d['archived'] or not one(c,'SELECT id FROM counters WHERE dept=? AND active=1 AND archived=0',(d['id'],)): raise Error('Booking unavailable.')
  if one(c,"SELECT id FROM tokens WHERE org=? AND owner=? AND status IN ('waiting','serving')",(o['id'],s['id'])): raise Error('You already have an active token.')
  if one(c,"SELECT count(*) n FROM tokens WHERE dept=? AND status='waiting'",(d['id'],))['n']>=d['capacity']: raise Error('Queue is full.')
  seq=d['seq']+1; c.execute('UPDATE departments SET seq=? WHERE id=?',(seq,d['id'])); code=secrets.token_urlsafe(24)
  c.execute("INSERT INTO tokens(org,dept,owner,code,number,purpose,free,walk,status,created) VALUES(?,?,?,?,?,?,?,?,'waiting',?)",(o['id'],d['id'],s['id'],code,f'{d["prefix"]}-{seq:04d}',purpose,num(f,'free',5,240),num(f,'walk',0,60),now())); return base+'/student?'+urlencode({'track':code}),None
 if a=='cancel':
  if not c.execute("UPDATE tokens SET status='cancelled',ended=? WHERE id=? AND org=? AND owner=? AND status='waiting'",(now(),num(f,'id',1,2**31-1),o['id'],s['id'])).rowcount: raise Error('No waiting token to cancel.')
  return base+'/student',None
 if not u: raise Error('Staff login required.',403)
 if a=='operate':
  k=counter(c,o,num(f,'id',1,2**31-1)); scope(u,k); op=f.get('op'); t=one(c,"SELECT * FROM tokens WHERE counter=? AND status='serving'",(k['id'],))
  if op=='next':
   if t or not k['active'] or k['archived'] or k['dept_archived'] or not k['dept_active']: raise Error('Finish current service or open the counter first.')
   t=one(c,"SELECT * FROM tokens WHERE dept=? AND status='waiting' ORDER BY id LIMIT 1",(k['dept'],))
   if not t: raise Error('No waiting tokens.')
   c.execute("UPDATE tokens SET status='serving',counter=?,started=? WHERE id=?",(k['id'],now(),t['id']))
  elif op in ('complete','missed'):
   if not t: raise Error('No current token.')
   c.execute('UPDATE tokens SET status=?,ended=? WHERE id=?',('completed' if op=='complete' else 'missed',now(),t['id']))
  elif op in ('pause','resume'):
   if k['archived'] or k['dept_archived']: raise Error('Archived counter.')
   if op=='pause' and busy(c,k['dept']) and not one(c,'SELECT id FROM counters WHERE dept=? AND id!=? AND active=1 AND archived=0',(k['dept'],k['id'])): raise Error('Finish pending tokens before pausing the last counter.')
   c.execute('UPDATE counters SET active=? WHERE id=?',(int(op=='resume'),k['id']))
  else: raise Error('Unknown operation.')
  log(c,o,u,op+' '+k['name']); return base+('/department' if u['role']=='manager' else '/counter'),None
 if u['role']!='admin': raise Error('Admin permission required.',403)
 if a=='add_dept':
  prefix=txt(f,'prefix',8).upper()
  if not re.fullmatch('[A-Z0-9]+',prefix): raise Error('Prefix must be letters and numbers.')
  c.execute('INSERT INTO departments(org,name,prefix,location,duration,capacity) VALUES(?,?,?,?,?,?)',(o['id'],txt(f,'name'),prefix,txt(f,'location'),num(f,'duration',1,120),num(f,'capacity',1,500)))
 elif a in ('edit_dept','dept_state','delete_dept'):
  d=dept(c,o,num(f,'id',1,2**31-1)); i=d['id']
  if a=='edit_dept': c.execute('UPDATE departments SET name=?,location=?,duration=?,capacity=? WHERE id=?',(txt(f,'name'),txt(f,'location'),num(f,'duration',1,120),num(f,'capacity',1,500),i))
  elif a=='dept_state':
   state=f.get('state');
   if state not in ('restore','pause','archive'): raise Error('Invalid state.')
   if state!='restore' and busy(c,i): raise Error('Finish or cancel pending tokens before pausing or archiving.')
   c.execute('UPDATE departments SET active=?,archived=? WHERE id=?',(int(state=='restore'),int(state=='archive'),i))
  else:
   if one(c,'SELECT id FROM tokens WHERE dept=?',(i,)) or one(c,'SELECT id FROM counters WHERE dept=?',(i,)) or one(c,'SELECT id FROM staff WHERE dept=?',(i,)): raise Error('Department has records or assignments. Archive instead; delete unused counters first.')
   c.execute('DELETE FROM departments WHERE id=?',(i,))
 elif a=='add_counter':
  d=dept(c,o,num(f,'dept',1,2**31-1));
  if d['archived']: raise Error('Restore department first.')
  c.execute('INSERT INTO counters(dept,name) VALUES(?,?)',(d['id'],txt(f,'name',60)))
 elif a in ('edit_counter','counter_state','delete_counter'):
  k=counter(c,o,num(f,'id',1,2**31-1)); i=k['id']
  if a=='edit_counter': c.execute('UPDATE counters SET name=? WHERE id=?',(txt(f,'name',60),i))
  elif a=='counter_state':
   state=f.get('state');
   if state not in ('restore','pause','archive'): raise Error('Invalid state.')
   if state!='restore' and (one(c,"SELECT id FROM tokens WHERE counter=? AND status='serving'",(i,)) or (busy(c,k['dept']) and not one(c,'SELECT id FROM counters WHERE dept=? AND id!=? AND active=1 AND archived=0',(k['dept'],i)))): raise Error('Finish pending service before closing this counter.')
   c.execute('UPDATE counters SET active=?,archived=? WHERE id=?',(int(state=='restore'),int(state=='archive'),i))
  else:
   if busy(c,k['dept']) or one(c,'SELECT id FROM tokens WHERE counter=?',(i,)) or one(c,'SELECT id FROM staff WHERE counter=?',(i,)): raise Error('Counter has history, pending work or assignments. Archive instead.')
   c.execute('DELETE FROM counters WHERE id=?',(i,))
 elif a=='add_staff':
  role=f.get('role'); did=cid=None
  if role=='manager': did=dept(c,o,num(f,'dept',1,2**31-1))['id']
  elif role=='operator': cid=counter(c,o,num(f,'counter',1,2**31-1))['id']
  else: raise Error('Invalid staff role.')
  c.execute('INSERT INTO staff(org,username,pw,role,dept,counter) VALUES(?,?,?,?,?,?)',(o['id'],username(f),pw_hash(password(f)),role,did,cid))
 elif a in ('staff_state','staff_password'):
  x=one(c,"SELECT * FROM staff WHERE id=? AND org=? AND role!='admin'",(num(f,'id',1,2**31-1),o['id']))
  if not x: raise Error('Staff account not found.')
  if a=='staff_state': c.execute('UPDATE staff SET active=? WHERE id=?',(1-x['active'],x['id']))
  else: c.execute('UPDATE staff SET pw=? WHERE id=?',(pw_hash(password(f)),x['id']))
  c.execute('DELETE FROM sessions WHERE staff=?',(x['id'],))
 elif a=='settings': c.execute('UPDATE institutions SET name=?,location=?,announcement=?,enabled=? WHERE id=?',(txt(f,'name'),txt(f,'location'),txt(f,'announcement',500),int('enabled' in f),o['id']))
 else: raise Error('Unknown action.')
 log(c,o,u,a); return base+'/admin#'+('departments' if 'dept' in a else 'counters' if 'counter' in a else 'staff' if 'staff' in a else 'settings'),None

def application(en,start):
 path=en.get('PATH_INFO','/'); method=en.get('REQUEST_METHOD','GET'); cookie=None; s=o=u=None; query={k:v[-1] for k,v in parse_qs(en.get('QUERY_STRING','')).items()}; page='home'
 def reply(status,body,ctype='text/html; charset=utf-8',extra=()):
  b=body.encode() if isinstance(body,str) else body; headers=[('Content-Type',ctype),('Content-Length',str(len(b))),('Cache-Control','no-store'),('X-Content-Type-Options','nosniff'),('Referrer-Policy','no-referrer'),('X-Frame-Options','DENY'),('Content-Security-Policy',"default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'")]+list(extra)
  if cookie: headers.append(('Set-Cookie',f'cf2={cookie}; Path=/; HttpOnly; SameSite=Lax; Max-Age={TTL}'+('; Secure' if SECURE else '')))
  start(f'{status} '+{200:'OK',303:'See Other',400:'Bad Request',401:'Unauthorized',403:'Forbidden',404:'Not Found',409:'Conflict',429:'Too Many Requests',500:'Internal Server Error'}.get(status,'Error'),headers); return [b]
 try:
  if path in ('/static/style.css','/static/app.js') and method=='GET': return reply(200,(ROOT/path.lstrip('/')).read_bytes(),'text/css' if path.endswith('css') else 'application/javascript')
  with db(True) as c:
   s,cookie=session(c,en)
   if path.startswith('/i/'):
    parts=path.strip('/').split('/'); o=one(c,'SELECT * FROM institutions WHERE slug=?',(parts[1],)); page=parts[2] if len(parts)==3 else 'student' if len(parts)==2 else 'invalid'
    if not o: raise Error('Workspace not found.',404)
    u=one(c,'SELECT * FROM staff WHERE id=? AND org=? AND active=1',(s['staff'],o['id'])) if s['staff'] else None
   elif path=='/signup': page='signup'
   elif path!='/': raise Error('Page not found.',404)
  if method=='POST':
   size=int(en.get('CONTENT_LENGTH') or 0)
   if not 0<size<=16000: raise Error('Invalid request size.')
   f={k:v[-1] for k,v in parse_qs(en['wsgi.input'].read(size).decode(),keep_blank_values=True,max_num_fields=40).items()}
   if not hmac.compare_digest(s['csrf'],f.get('csrf','')): raise Error('Refresh this page and try again.',403)
   with db(True) as c:
    if f.get('action') in ('signup','login','join'): rate(c,f.get('action')+':'+en.get('REMOTE_ADDR',''),8 if f.get('action')=='signup' else 40,300)
   with db(True) as c:
    s=one(c,'SELECT * FROM sessions WHERE id=? AND expires>?',(s['id'],now()))
    if not s: raise Error('Session expired.',403)
    u=one(c,'SELECT * FROM staff WHERE id=? AND org=? AND active=1',(s['staff'],o['id'])) if o and s['staff'] else None
    if o: o=one(c,'SELECT * FROM institutions WHERE id=?',(o['id'],))
    dest,new=act(c,s,o,u,f); cookie=new or cookie
   return reply(303,'Redirecting',extra=[('Location',dest)])
  if method!='GET': raise Error('Unsupported method.')
  with db() as c:
   if page in ('home','signup'): body=home(c,s,page)
   elif page=='student': body=student(c,s,o,query)
   elif page=='display': body=display(c,o)
   elif page=='login': body=hero('AUTHORIZED STAFF','Welcome back.',o['name'])+card('Staff login',form(s,'login',field('Username','username',extra='required autocomplete="username"')+field('Password','password','password',extra='required autocomplete="current-password"')+btn('Sign in')))
   elif page in ('admin','counter','department','export'):
    if not u: return reply(303,'Sign in',extra=[('Location','/i/'+o['slug']+'/login')])
    if page in ('admin','export') and u['role']!='admin': raise Error('Admin permission required.',403)
    if page=='export':
     out=io.StringIO(); w=csv.writer(out); w.writerow(['Token','Department','Purpose','Status','Created','Started','Ended'])
     for t in allr(c,'SELECT t.*,d.name FROM tokens t JOIN departments d ON d.id=t.dept WHERE t.org=?',(o['id'],)):
      vals=[t['number'],t['name'],t['purpose'],t['status'],stamp(t['created']),stamp(t['started']),stamp(t['ended'])]; w.writerow(["'"+v if v.startswith(('=','+','-','@','\t','\r')) else v for v in vals])
     return reply(200,out.getvalue(),'text/csv; charset=utf-8', [('Content-Disposition','attachment; filename="campusflow-tokens.csv"')])
    body=admin(c,s,o,u) if page=='admin' else operator(c,s,o,u)
   else: raise Error('Page not found.',404)
  return reply(200,layout(page.title(),body,o,u,s))
 except (Error,sqlite3.IntegrityError,ValueError) as e:
  msg=e.msg if isinstance(e,Error) else 'Duplicate record or invalid input. Check your entries.'; status=e.status if isinstance(e,Error) else 409
  return reply(status,layout('Please check',card('Action not completed','<p>'+esc(msg)+'</p>'+link(path,'Return to page','primary')),o,u,s))
 except Exception as e:
  print(type(e).__name__,str(e),flush=True); return reply(500,'Unexpected server error. Please return to the home page.')
class Threaded(ThreadingMixIn,WSGIServer): daemon_threads=True
if __name__=='__main__':
 p=argparse.ArgumentParser(); p.add_argument('command',nargs='?',choices=['serve','init'],default='serve'); p.add_argument('--host',default='127.0.0.1'); p.add_argument('--port',type=int,default=8000); a=p.parse_args(); init()
 if a.command=='serve':
  print(f'CampusFlow running at http://{a.host}:{a.port} — local pilot',flush=True); make_server(a.host,a.port,application,server_class=Threaded).serve_forever()
else: init()
