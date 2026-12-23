"""NetGuardian Flask dashboard backend.

Run this file from the dashboard directory while scanner/main.py is running
in a separate terminal. Both processes use scanner/db.py and the same SQLite DB.
"""

import sys, os, secrets, hmac, csv, io, re, json, time, ipaddress
from urllib.parse import urlsplit
from datetime import datetime, timedelta
from pathlib import Path

SCANNER_DIR = Path(__file__).resolve().parent.parent / "scanner"
sys.path.insert(0, str(SCANNER_DIR))

import db  # noqa: E402
from flask import Flask, jsonify, render_template, request, Response, send_file
import settings
from incident_intelligence import enrich_alert
try:
    from flask_sock import Sock
except ImportError:
    Sock=None

app = Flask(
    __name__,
    template_folder=str(Path(__file__).resolve().parent / "templates"),
)


def credentials():
    if os.getenv('NETGUARDIAN_PASSWORD'): return os.environ['NETGUARDIAN_PASSWORD']
    path=Path(__file__).resolve().parents[1]/'data'/'dashboard_password.txt'
    path.parent.mkdir(parents=True,exist_ok=True)
    if not path.exists():
        try:
            with path.open('x') as f: f.write(secrets.token_urlsafe(18))
        except FileExistsError: pass
        try: path.chmod(0o600)
        except OSError: pass
    return os.getenv('NETGUARDIAN_PASSWORD') or path.read_text().strip()


@app.before_request
def protect():
    auth=request.authorization
    if not auth or not hmac.compare_digest((auth.username or '').encode(), b'admin') or not hmac.compare_digest((auth.password or '').encode(), credentials().encode()):
        return Response('Authentication required',401,{'WWW-Authenticate':'Basic realm="NetGuardian", charset="UTF-8"'})
    if request.method not in ('GET','HEAD','OPTIONS') and request.headers.get('X-NetGuardian-Request')!='1':
        return jsonify(error='Missing request protection header'),403


@app.after_request
def headers(response):
    response.headers['Cache-Control']='no-store'
    response.headers['X-Content-Type-Options']='nosniff'
    response.headers['X-Frame-Options']='DENY'
    response.headers['Referrer-Policy']='no-referrer'
    return response


@app.get('/api/status')
def status():
    h=db.get_runtime('heartbeat',{}) or {}; mode=db.get_runtime('mode','live')
    try: active=bool(h.get('at') and (datetime.now()-datetime.fromisoformat(h['at'])).total_seconds()<max(90,h.get('interval',30)*3) and not h.get('error'))
    except (TypeError,ValueError): active=False
    return jsonify(heartbeat=h,active=active,mode=mode,ml=db.get_runtime('ml',{}),identity=db.get_runtime('identity',{}),settings=settings.load())


@app.route('/api/settings',methods=['GET','POST'])
def config():
    if request.method=='GET': return jsonify(settings.load())
    try: return jsonify(settings.save(request.get_json()))
    except (ValueError,TypeError) as exc: return jsonify(error=str(exc)),400


@app.get('/api/history')
def history(): return jsonify(db.history())


@app.get('/api/device-hourly/<mac>')
def api_device_hourly(mac):
    if not re.fullmatch(r"[0-9a-fA-F]{2}(?::[0-9a-fA-F]{2}){5}", mac):
        return jsonify(error="Invalid MAC address"), 400
    try:
        report = db.device_hourly_traffic(mac.lower())
        if report is None:
            return jsonify(error="Device not found"), 404
        report["mode"] = db.get_runtime("mode", "live")
        return jsonify(report)
    except Exception:
        app.logger.exception("Could not load hourly device traffic")
        return jsonify(error="Could not load hourly traffic"), 500


def safe_csv(value):
    v=str(value if value is not None else '')
    return "'"+v if v.startswith(('=','+','-','@','\t','\r','\n')) else v


@app.get('/report.csv')
def report_csv():
    out=io.StringIO(); writer=csv.writer(out)
    writer.writerow(['mode','id','timestamp','severity','type','category','device_mac','ip','source_ip','destination_ip','source_port','destination_port','protocol','message','evidence','risk','mitigation_steps','acknowledged'])
    for a in _recent_incidents(10000):
        details=a.get('details') or {}
        writer.writerow([safe_csv(db.get_runtime('mode','live')), safe_csv(a.get('id')), safe_csv(a.get('timestamp')),
            safe_csv(a.get('severity')), safe_csv(a.get('title')), safe_csv(a.get('category')), safe_csv(a.get('mac')),
            safe_csv(a.get('ip')), safe_csv(a.get('source_ip')), safe_csv(a.get('destination_ip')),
            safe_csv(a.get('source_port')), safe_csv(a.get('destination_port')), safe_csv(a.get('protocol')),
            safe_csv(a.get('message')), safe_csv(details.get('evidence','')), safe_csv(a.get('risk')),
            safe_csv(' | '.join(a.get('mitigation') or [])), safe_csv(a.get('acknowledged'))])
    return Response(out.getvalue(),mimetype='text/csv',headers={'Content-Disposition':'attachment; filename=NetGuardian_incident_report.csv'})


@app.get('/report.pdf')
def report_pdf():
    from reportlab.platypus import SimpleDocTemplate, Paragraph, Spacer, ListFlowable, ListItem
    from reportlab.lib.styles import getSampleStyleSheet
    from reportlab.lib import colors
    from xml.sax.saxutils import escape
    out=io.BytesIO(); styles=getSampleStyleSheet(); mode=db.get_runtime('mode','live')
    incidents=_recent_incidents(500)
    story=[Paragraph('NetGuardian | Attack Intelligence & Incident Report',styles['Title']),
           Paragraph('Mode: '+escape(str(mode))+' | Generated: '+datetime.now().isoformat(timespec='seconds'),styles['Normal']),
           Paragraph('Events are monitoring observations or indicator matches. They are not automatically confirmed attacks.',styles['Italic']),
           Paragraph(f'Total incidents: {len(incidents)} | Open: {sum(not a.get("acknowledged") for a in incidents)}',styles['Normal']),Spacer(1,12)]
    for a in incidents:
        story.append(Paragraph(escape(f"#{a['id']} | {a['title']} | {a.get('severity','low').upper()} | {a['timestamp']}"),styles['Heading3']))
        story.append(Paragraph(escape(a.get('message') or ''),styles['BodyText']))
        details=a.get('details') or {}
        fields=[]
        for label,key in [('Source IP','source_ip'),('Destination IP','destination_ip'),('Source MAC','source_mac'),('Source port','source_port'),('Destination port','destination_port'),('Protocol','protocol'),('Evidence','evidence'),('Indicator source','indicator_source')]:
            value=details.get(key) or (a.get('destination_ip') if key=='destination_ip' else None)
            if value is not None: fields.append(f'{label}: {value}')
        if a.get('ip'): fields.append(f"Alert IP: {a.get('ip')}")
        if fields: story.append(Paragraph(escape(' | '.join(map(str,fields))),styles['BodyText']))
        story.append(Paragraph(escape('Risk: '+a.get('risk','')),styles['BodyText']))
        story.append(Paragraph('Recommended mitigation:',styles['BodyText']))
        story.append(ListFlowable([ListItem(Paragraph(escape(step),styles['BodyText'])) for step in a.get('mitigation',[])],bulletType='bullet'))
        story.append(Paragraph('Status: '+('Acknowledged' if a.get('acknowledged') else 'Open'),styles['BodyText']))
        story.append(Spacer(1,10))
    if not incidents: story.append(Paragraph('No incidents are currently stored. The report contains no fabricated events.',styles['BodyText']))
    SimpleDocTemplate(out, title='NetGuardian Incident Report').build(story); out.seek(0)
    return send_file(out,mimetype='application/pdf',as_attachment=True,download_name='NetGuardian_Incident_Report.pdf')


def _json_error(message, status=500):
    return jsonify({"error": message}), status


@app.route("/")
def index():
    return render_template("index.html")


@app.route("/api/health")
def api_health():
    """Simple endpoint to confirm the dashboard can reach its database."""
    try:
        conn = db.get_connection()
        conn.execute("SELECT 1").fetchone()
        conn.close()
        return jsonify({"status": "ok", "database": "connected"})
    except Exception as exc:
        app.logger.exception("Database health check failed")
        return _json_error("Internal server error")


@app.route("/api/devices")
def api_devices():
    """Return devices in the shape expected by the dashboard frontend."""
    try:
        devices = db.get_all_devices()
        conn = db.get_connection()
        try:
            # The devices table stores last_seen but not last_ip. Get the most
            # recently logged IP for each MAC from connection_log instead.
            rows = conn.execute(
                """SELECT c.mac, c.ip
                   FROM connection_log c
                   INNER JOIN (
                       SELECT mac, MAX(id) AS max_id
                       FROM connection_log
                       GROUP BY mac
                   ) latest ON latest.max_id = c.id"""
            ).fetchall()
            last_ip_by_mac = {row["mac"]: row["ip"] for row in rows}
        finally:
            conn.close()

        for device in devices:
            try: device['dhcp_fingerprint']=json.loads(device.get('dhcp_fingerprint') or 'null')
            except (ValueError,TypeError): device['dhcp_fingerprint']=None
            device["last_ip"] = device.get("last_ip") or last_ip_by_mac.get(device.get("mac"))
            try: device['online'] = device.get('evidence') in ('active','traffic') and (datetime.now()-datetime.fromisoformat(device['last_seen'])).total_seconds() <= max(90,settings.load()['scan_interval']*3)
            except (ValueError,TypeError): device['online']=False
        return jsonify(devices)
    except Exception as exc:
        app.logger.exception("Could not load devices")
        return _json_error("Internal server error")


@app.route("/api/alerts")
def api_alerts():
    try:
        return jsonify(db.get_recent_alerts(limit=200))
    except Exception as exc:
        app.logger.exception("Could not load alerts")
        return _json_error("Internal server error")


def _recent_incidents(limit=500):
    return [enrich_alert(a) for a in db.get_recent_alerts(limit=limit)]


@app.get('/api/attack-intelligence')
def api_attack_intelligence():
    """Structured incident log, event distribution and local IP indicators."""
    try:
        incidents = _recent_incidents(1000)
        categories, severities, observed = {}, {}, {}
        for incident in incidents:
            category = incident['category']
            categories[category] = categories.get(category, 0) + 1
            severity = (incident.get('severity') or 'low').lower()
            severities[severity] = severities.get(severity, 0) + 1
            if incident.get('alert_type') == 'MALICIOUS_IP_MATCH':
                ip = incident.get('destination_ip') or incident.get('ip')
                if ip:
                    row = observed.setdefault(ip, {'matches': 0, 'last_observed': None})
                    row['matches'] += 1
                    if not row['last_observed'] or (incident.get('timestamp') or '') > row['last_observed']:
                        row['last_observed'] = incident.get('timestamp')
        indicators = []
        for indicator in db.get_threat_indicators(active_only=True):
            match = observed.get(indicator['ip'], {})
            indicators.append({**indicator, 'observed_matches': match.get('matches', 0),
                               'last_observed': match.get('last_observed')})
        summary = {
            'total_incidents': len(incidents),
            'open_incidents': sum(1 for a in incidents if not a.get('acknowledged')),
            'high_severity': sum(1 for a in incidents if (a.get('severity') or '').lower() in ('high', 'critical')),
            'threat_matches': sum(v['matches'] for v in observed.values()),
            'active_indicators': len(indicators),
        }
        distribution = [{'category': k, 'count': v} for k, v in sorted(categories.items(), key=lambda x: (-x[1], x[0]))]
        return jsonify({'summary': summary, 'distribution': distribution,
                        'severity_distribution': severities, 'incidents': incidents,
                        'indicators': indicators,
                        'observed_threat_ips': [{'ip': ip, **data} for ip, data in sorted(observed.items())]})
    except Exception:
        app.logger.exception('Could not build attack-intelligence view')
        return _json_error('Internal server error')


@app.get('/api/incidents/<int:incident_id>')
def api_incident_detail(incident_id):
    try:
        incident = next((a for a in _recent_incidents(2000) if a.get('id') == incident_id), None)
        return jsonify(incident) if incident else _json_error('Incident not found', 404)
    except Exception:
        app.logger.exception('Could not load incident %s', incident_id)
        return _json_error('Internal server error')


@app.route('/api/threat-intel', methods=['GET', 'POST'])
def api_threat_intel():
    if request.method == 'GET':
        try:
            return jsonify(db.get_threat_indicators(active_only=True))
        except Exception:
            app.logger.exception('Could not load threat indicators')
            return _json_error('Internal server error')
    payload = request.get_json(silent=True) or {}
    if not isinstance(payload, dict): return _json_error('Expected a JSON object.', 400)
    try:
        ip_value = str(payload.get('ip', '')).strip()
        parsed = ipaddress.ip_address(ip_value)
        if parsed.version != 4: raise ValueError('This release matches IPv4 indicators only; IPv6 capture is not implemented.')
        if parsed.is_multicast or parsed.is_unspecified:
            raise ValueError('Enter a unicast IP address.')
        source = str(payload.get('source') or 'Manual analyst entry').strip()
        severity = str(payload.get('severity') or 'high').lower().strip()
        notes = str(payload.get('notes') or '').strip()
        if not source or len(source) > 120: raise ValueError('Source must be 1–120 characters.')
        if severity not in ('info', 'low', 'medium', 'high', 'critical'): raise ValueError('Invalid severity.')
        if len(notes) > 500: raise ValueError('Notes must be 500 characters or fewer.')
        item = db.upsert_threat_indicator(str(parsed), source, severity, notes)
        return jsonify(item), 201
    except ValueError as exc:
        return _json_error(str(exc), 400)
    except Exception:
        app.logger.exception('Could not save threat indicator')
        return _json_error('Internal server error')


@app.delete('/api/threat-intel/<int:indicator_id>')
def api_delete_threat_indicator(indicator_id):
    try:
        if not db.deactivate_threat_indicator(indicator_id): return _json_error('Active indicator not found', 404)
        return jsonify({'status': 'ok', 'id': indicator_id, 'active': False})
    except Exception:
        app.logger.exception('Could not deactivate threat indicator %s', indicator_id)
        return _json_error('Internal server error')


@app.route("/api/traffic")
def api_traffic():
    """Return protocol totals and recent packet metadata for the UI.

    The frontend expects protocol_stats as [{protocol, bytes}], not a dict.
    """
    try:
        raw_stats = db.get_protocol_stats()
        protocol_stats = [
            {"protocol": protocol, "bytes": int(byte_count)}
            for protocol, byte_count in raw_stats.items()
        ]
        recent_packets = db.get_recent_packets(limit=50)
        return jsonify({
            "protocol_stats": protocol_stats,
            "recent_packets": recent_packets,
        })
    except Exception as exc:
        app.logger.exception("Could not load traffic telemetry")
        return _json_error("Internal server error")


@app.route("/api/trust/<path:mac>", methods=["POST"])
def api_trust_device(mac):
    try:
        if not re.fullmatch(r'[0-9a-f]{2}(:[0-9a-f]{2}){5}',mac) or not any(d['mac']==mac for d in db.get_all_devices()): return _json_error('Device not found',404)
        db.mark_as_baseline(mac)
        return jsonify({"status": "ok", "mac": mac, "is_baseline": True})
    except Exception as exc:
        app.logger.exception("Could not trust device %s", mac)
        return _json_error("Internal server error")


@app.route("/api/untrust/<path:mac>", methods=["POST"])
def api_untrust_device(mac):
    try:
        conn = db.get_connection()
        try:
            cursor = conn.execute(
                "UPDATE known_devices SET is_baseline = 0 WHERE mac = ?",
                (mac,),
            )
            conn.commit()
            if cursor.rowcount == 0:
                return _json_error("Device not found", 404)
        finally:
            conn.close()
        return jsonify({"status": "ok", "mac": mac, "is_baseline": False})
    except Exception as exc:
        app.logger.exception("Could not untrust device %s", mac)
        return _json_error("Internal server error")


@app.route("/api/alerts/<int:alert_id>/ack", methods=["POST"])
def api_ack_alert(alert_id):
    try:
        conn = db.get_connection()
        try:
            cursor = conn.execute(
                "UPDATE alerts SET acknowledged = 1 WHERE id = ?",
                (alert_id,),
            )
            conn.commit()
            if cursor.rowcount == 0:
                return _json_error("Alert not found", 404)
        finally:
            conn.close()
        return jsonify({"status": "ok", "id": alert_id, "acknowledged": True})
    except Exception as exc:
        app.logger.exception("Could not acknowledge alert %s", alert_id)
        return _json_error("Internal server error")


@app.route("/api/alerts/ack-all", methods=["POST"])
def api_ack_all_alerts():
    try:
        conn = db.get_connection()
        try:
            conn.execute("UPDATE alerts SET acknowledged = 1 WHERE acknowledged = 0")
            conn.commit()
        finally:
            conn.close()
        return jsonify({"status": "ok", "acknowledged": "all"})
    except Exception as exc:
        app.logger.exception("Could not acknowledge all alerts")
        return _json_error("Internal server error")


@app.errorhandler(404)
def not_found(_error):
    return jsonify({"error": "Endpoint not found"}), 404


def websocket_origin_allowed(origin, host):
    try:
        o=urlsplit(origin or ''); h=urlsplit('http://'+host)
        return o.scheme=='http' and o.netloc==host and h.hostname in ('127.0.0.1','localhost') and not o.path and not o.query and not o.fragment
    except ValueError: return False

if Sock is not None:
    app.config['SOCK_SERVER_OPTIONS']={'ping_interval':25}
    sock=Sock(app)
    @sock.route('/ws/telemetry')
    def telemetry_socket(ws):
        # Flask before_request performs Basic Auth; independently reject cross-origin sockets.
        if not websocket_origin_allowed(request.headers.get('Origin'),request.host):
            ws.close(reason=1008,message='Origin denied'); return
        previous=None
        try:
            while ws.connected:
                # Push on scanner heartbeat changes; the browser retrieves the latest authenticated API snapshot.
                heartbeat=db.get_runtime('heartbeat',{}) or {}
                revision=json.dumps(heartbeat,sort_keys=True)
                if revision!=previous:
                    ws.send(json.dumps({'type':'telemetry','revision':revision})); previous=revision
                # receive detects closure; clients need not send data.
                ws.receive(timeout=2)
        except Exception:
            pass

if __name__ == "__main__":
    db.init_db()
    print("Dashboard login: admin; password:", credentials(), flush=True)
    # Debug reloader disabled to avoid starting duplicate dashboard processes.
    app.run(host="127.0.0.1", port=5000, debug=False)
