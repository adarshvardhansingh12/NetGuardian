"""Run locally; never share the generated private configuration file."""
import sys, json, getpass
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'scanner'))
import alerts

def main():
    print('NetGuardian notifications — credentials remain on this computer.\nOnly use a private Discord channel and an email account you control.')
    c=alerts.config()
    for key,label,secret in [('webhook','Discord webhook URL',True),('user','Gmail address',False),('password','Gmail app password (not your normal password)',True),('recipient','Recipient email',False)]:
        value=(getpass.getpass if secret else input)(label+' (Enter keeps existing; - clears): ').strip()
        if value: c[key]='' if value=='-' else value.replace(' ','') if key=='password' else value
    if c.get('webhook') and not alerts.valid_webhook(c['webhook']): print('Invalid Discord webhook URL; nothing saved.'); return
    for key in ('discord_min','email_min'):
        v=input(key+' [info/low/medium/high/critical; Enter keeps medium/existing]: ').strip().lower()
        if v and v not in alerts.LEVELS: print('Invalid severity; nothing saved.'); return
        c[key]=v or c.get(key,'medium')
    alerts.CONFIG.parent.mkdir(parents=True,exist_ok=True)
    tmp=alerts.CONFIG.with_suffix('.tmp'); tmp.write_text(json.dumps(c,indent=2),encoding='utf-8'); tmp.replace(alerts.CONFIG)
    try: alerts.CONFIG.chmod(0o600)
    except OSError: pass
    print('Saved locally. Testing with a clearly labeled synthetic notification (no device identifiers).')
    print('Discord:',alerts.send_discord_alert('NetGuardian TEST — notification connectivity check only.',c))
    print('Email:',alerts.send_email_alert('NetGuardian TEST','Notification connectivity check only.',c))
if __name__=='__main__': main()
