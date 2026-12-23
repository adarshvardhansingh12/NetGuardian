"""Per-device Isolation Forest using observed metadata only; no attack attribution."""
import time
import numpy as np
from sklearn.ensemble import IsolationForest
from datetime import datetime
import db, settings
_models={}

def score(mac,current,config=None):
    cfg=config or settings.load(); history=db.get_feature_history(mac,500)
    if len(history)<cfg['min_samples'] or sum(r[1]>0 for r in history)<10:
        return {'ready':False,'samples':len(history),'required':cfg['min_samples'],'reason':'Collecting observed traffic baseline'}
    cached=_models.get(mac); now=time.monotonic()
    if not cached or now-cached[0]>=max(60,cfg['scan_interval']*10):
        model=IsolationForest(n_estimators=100,contamination=0.05,random_state=42,n_jobs=1)
        model.fit(np.array(history,dtype=float)); _models[mac]=(now,model)
    model=_models[mac][1]; x=np.array([current],dtype=float)
    return {'ready':True,'samples':len(history),'required':cfg['min_samples'],'is_anomaly':bool(model.predict(x)[0]==-1),'score':float(model.decision_function(x)[0])}

def check_ml_anomaly(mac,ip,features,config=None):
    cfg=config or settings.load(); r=score(mac,[features['bytes'],features['packets'],features['dests'],datetime.now().hour],cfg)
    if r.get('is_anomaly') and features['packets']>0:
        msg=f'Isolation Forest unusual metadata pattern for {mac} ({ip}), score {r["score"]:.3f}; review required.'
        if db.create_alert(mac,ip,'ML_ANOMALY',msg,'medium',cfg['cooldown_seconds'],details={'source_ip':ip,'source_mac':mac,'bytes':int(features['bytes']),'packets':int(features['packets']),'unique_destinations':int(features['dests']),'model':'Isolation Forest','model_score':round(float(r['score']),6),'evidence':'Traffic metadata differs from the device-specific learned baseline'}): return r,msg
    return r,None
