"""Optional, opt-in external notices. No raw network identifiers sent by default."""
import os, json, smtplib, ssl, urllib.request, re, threading, queue
from pathlib import Path
from email.message import EmailMessage
CONFIG=Path(__file__).resolve().parents[1]/'data'/'notifications.json'
LEVELS={'info':0,'low':1,'medium':2,'high':3,'critical':4}
_jobs=queue.Queue(maxsize=64); _worker=None; _lock=threading.Lock()

def config():
    try: c=json.loads(CONFIG.read_text(encoding='utf-8')) if CONFIG.exists() else {}
    except (ValueError,OSError): c={}
    return {**c, **{k:os.environ[e] for k,e in [('webhook','NETGUARDIAN_DISCORD_WEBHOOK'),('user','NETGUARDIAN_SMTP_USER'),('password','NETGUARDIAN_SMTP_PASSWORD'),('recipient','NETGUARDIAN_ALERT_RECIPIENT')] if os.getenv(e)}}

def send_email_alert(subject,message,c=None):
    c=config() if c is None else c
    if not all(c.get(k) for k in ('user','password','recipient')): return 'not configured'
    try:
        msg=EmailMessage(); msg['Subject']=subject; msg['From']=c['user']; msg['To']=c['recipient']; msg.set_content(message)
        with smtplib.SMTP('smtp.gmail.com',587,timeout=10) as server:
            server.ehlo(); server.starttls(context=ssl.create_default_context()); server.ehlo(); server.login(c['user'],c['password']); server.send_message(msg)
        return 'sent'
    except Exception as exc: return 'failed: '+type(exc).__name__

def valid_webhook(url):
    return bool(re.fullmatch(r'https://discord\.com/api/webhooks/\d+/[A-Za-z0-9_.-]+',url or ''))

def send_discord_alert(message,c=None):
    c=config() if c is None else c; url=c.get('webhook','')
    if not url: return 'not configured'
    if not valid_webhook(url): return 'invalid webhook URL'
    try:
        payload=json.dumps({'content':message[:1800],'allowed_mentions':{'parse':[]}}).encode()
        req=urllib.request.Request(url,data=payload,headers={'Content-Type':'application/json','User-Agent':'NetGuardian/2.1'})
        with urllib.request.urlopen(req,timeout=10) as response:
            return 'sent' if 200<=response.status<300 else 'failed: HTTP response'
    except Exception as exc: return 'failed: '+type(exc).__name__

def classify(message):
    for prefix,kind,level in [('Newly observed','NEW_DEVICE','info'),('Unreviewed device','QUIET_HOURS','low'),('Traffic volume','TRAFFIC_OUTLIER','medium'),('Isolation Forest','ML_ANOMALY','medium'),('Multiple MAC','IP_MAC_CONFLICT','medium'),('Possible port scan','PORT_SCAN_SUSPECTED','high'),('Observed traffic from','MALICIOUS_IP_MATCH','high')]:
        if message.startswith(prefix): return kind,level
    return 'OBSERVATION','info'

def deliver(kind,level,c=None):
    c=config() if c is None else c
    body=f'NetGuardian | {kind} | {level.upper()} | Review the local dashboard. Advisory observation, not a confirmed attack.'
    out={}
    for name,threshold,send in [('Discord',c.get('discord_min','medium'),lambda:send_discord_alert(body,c)),('Email',c.get('email_min','medium'),lambda:send_email_alert('NetGuardian '+level.upper(),body,c))]:
        out[name]=send() if LEVELS.get(level,0)>=LEVELS.get(threshold,2) else 'below threshold'
    return out

def _run():
    while True:
        kind,level=_jobs.get()
        try: print('[notifications]',deliver(kind,level),flush=True)
        except Exception: print('[notifications] delivery failed',flush=True)
        finally: _jobs.task_done()

def dispatch(message,subject='NetGuardian Alert'):
    global _worker
    print('[ALERT]',message,flush=True)
    c=config()
    if not (c.get('webhook') or c.get('user')): return
    with _lock:
        if _worker is None or not _worker.is_alive():
            _worker=threading.Thread(target=_run,daemon=True); _worker.start()
    try: _jobs.put_nowait(classify(message))
    except queue.Full: print('[notifications] queue full; alert remains in local DB',flush=True)
