"""NetGuardian Week 9/10 evidence helper. Run from project root using .venv Python.
No network traffic is generated, no project settings are changed, DB is read-only.
"""
import argparse, json, os, platform, statistics, sqlite3, time
from datetime import datetime
from pathlib import Path
import psutil
ROOT = Path(__file__).resolve().parent
OUT = ROOT / 'validation_results'

def save(name, data):
    OUT.mkdir(exist_ok=True)
    path = OUT / name
    path.write_text(json.dumps(data, indent=2), encoding='utf-8')
    print(json.dumps(data, indent=2)); print('\nSaved:', path)

def benchmark():
    import numpy as np, sklearn
    from sklearn.ensemble import IsolationForest
    from sklearn.svm import OneClassSVM
    from sklearn.preprocessing import StandardScaler
    from sklearn.pipeline import make_pipeline
    from sklearn.metrics import confusion_matrix, accuracy_score, precision_score, recall_score, f1_score
    from threadpoolctl import threadpool_limits
    rng = np.random.default_rng(2026)
    def normal(n):
        b = np.clip(rng.normal(100000, 18000, n), 30000, None)
        return np.column_stack([b, np.clip(b/rng.normal(950,100,n),1,None), rng.integers(2,9,n), rng.integers(8,20,n)])
    train=normal(500); normal_test=normal(200)
    spikes=normal(50); spikes[:,0]*=rng.uniform(4,10,50); spikes[:,1]*=rng.uniform(3,8,50)
    dests=normal(50); dests[:,2]=rng.integers(25,70,50)
    X=np.concatenate([normal_test,spikes,dests]); y=np.r_[np.zeros(200,int),np.ones(100,int)]
    result={'timestamp':datetime.now().isoformat(),'platform':platform.system(),'python':platform.python_version(),'sklearn':sklearn.__version__,'logical_cpus':psutil.cpu_count(),'ram_gib':round(psutil.virtual_memory().total/1024**3,2),'dataset':'Synthetic only; 500 training normals; 200 normal and 100 anomalous holdout samples; seed 2026','repetitions':5,'models':{}}
    factories={'Isolation Forest':lambda:IsolationForest(n_estimators=100,contamination=.05,random_state=42,n_jobs=1),'One-Class SVM':lambda:make_pipeline(StandardScaler(),OneClassSVM(nu=.05,gamma='scale'))}
    with threadpool_limits(limits=1):
        for name, factory in factories.items():
            timings=[]
            for _ in range(5):
                model=factory(); w=time.perf_counter(); c=time.process_time(); model.fit(train)
                fit_cpu=time.process_time()-c; fit_wall=time.perf_counter()-w
                w=time.perf_counter(); c=time.process_time(); pred=(model.predict(X)==-1).astype(int)
                timings.append((fit_wall,fit_cpu,time.perf_counter()-w,time.process_time()-c))
            tn,fp,fn,tp=map(int,confusion_matrix(y,pred,labels=[0,1]).ravel())
            result['models'][name]={'accuracy_pct':round(100*accuracy_score(y,pred),2),'precision_pct':round(100*precision_score(y,pred,zero_division=0),2),'recall_pct':round(100*recall_score(y,pred,zero_division=0),2),'f1_pct':round(100*f1_score(y,pred,zero_division=0),2),'false_positive_pct':round(100*fp/(tn+fp),2),'confusion_matrix':{'tn':tn,'fp':fp,'fn':fn,'tp':tp},**{k:round(statistics.median(v)*1000,3) for k,v in zip(['fit_wall_ms','fit_cpu_ms','predict_300_wall_ms','predict_300_cpu_ms'],zip(*timings))}}
    save('week9_model_benchmark.json',result)

def processes():
    found={}
    for p in psutil.process_iter(['name','cmdline','cwd','create_time']):
        try:
            info=p.info
            if not (info['name'] or '').lower().startswith('python'): continue
            cwd=Path(info['cwd'] or '.').resolve()
            for arg in info['cmdline'] or []:
                if not arg.lower().endswith('.py'): continue
                path=(cwd / arg).resolve()
                if path in (ROOT/'scanner'/'main.py',ROOT/'dashboard'/'app.py'):
                    found[(p.pid,info['create_time'])]=(p,'scanner' if path.parent.name=='scanner' else 'dashboard')
        except (psutil.Error,OSError,ValueError): continue
    return found

def heartbeat():
    path=Path(os.getenv('NETGUARDIAN_DB',str(ROOT/'data'/'network_monitor.db'))).resolve()
    with sqlite3.connect(path.as_uri()+'?mode=ro',uri=True,timeout=5) as con:
        row=con.execute("SELECT value FROM runtime WHERE key='heartbeat'").fetchone()
        hb=json.loads(row[0]) if row else {}
        mode=con.execute("SELECT value FROM runtime WHERE key='mode'").fetchone()
        if not mode or json.loads(mode[0])!='live': raise RuntimeError('Start live scanner, not demo mode')
        stamp=hb.get('at'); age=(datetime.now()-datetime.fromisoformat(stamp)).total_seconds() if stamp else None
        interval=hb.get('interval') or 30
        return stamp,age,bool(hb.get('capture')),bool(hb.get('error')),interval

def stability(minutes):
    found=processes()
    if {role for _,role in found.values()}!={'scanner','dashboard'}: raise SystemExit('Start both live scanner and dashboard; run this script in the same project folder (as administrator if needed).')
    stamp,age,capture,error,interval=heartbeat()
    if age is None or age>max(60,3*interval) or not capture or error: raise SystemExit('Live scanner heartbeat is not healthy. Check dashboard first.')
    rows=[]; unique=set(); failed=0; started=time.monotonic(); cpus=psutil.cpu_count() or 1
    for p,_ in found.values(): p.cpu_percent(None)
    print(f'Observing existing live processes for {minutes} minutes; use your network normally. No traffic is generated.',flush=True)
    interrupted=False
    try:
        while time.monotonic()-started<minutes*60:
            time.sleep(min(5,max(0,minutes*60-(time.monotonic()-started))))
            current=processes(); row={'elapsed_s':round(time.monotonic()-started,1),'process_set_unchanged':set(current)==set(found)}
            for role in ('scanner','dashboard'):
                cpu=ram=0; count=0
                for key,(p,r) in found.items():
                    if r!=role or key not in current: continue
                    try:
                        cpu+=p.cpu_percent(None)/cpus; ram+=p.memory_info().rss/1024**2; count+=1
                    except psutil.Error: pass
                row[role+'_cpu_pct_total_machine']=round(cpu,3) if count else None
                row[role+'_rss_mib']=round(ram,2) if count else None
                row[role+'_process_count']=count
            try:
                stamp,age,capture,error,interval=heartbeat()
                if stamp: unique.add(stamp)
                row.update(heartbeat_age_s=round(age,2) if age is not None else None,capture_running=capture,scanner_error=error,heartbeat_healthy=bool(age is not None and 0<=age<=max(60,3*interval) and capture and not error))
            except (sqlite3.Error,RuntimeError,ValueError,OSError): row['heartbeat_healthy']=False
            if not row['heartbeat_healthy'] or not row['process_set_unchanged'] or not row['scanner_process_count'] or not row['dashboard_process_count']: failed+=1
            rows.append(row)
            if len(rows)%12==0: print(f"Elapsed {row['elapsed_s']:.0f}s | healthy heartbeat: {row['heartbeat_healthy']} | scanner RAM: {row['scanner_rss_mib']} MiB",flush=True)
    except KeyboardInterrupt: interrupted=True
    summary={}
    for role in ('scanner','dashboard'):
        for suffix in ('cpu_pct_total_machine','rss_mib'):
            k=role+'_'+suffix; vals=[r[k] for r in rows if r[k] is not None]
            summary[k]={'mean':round(statistics.mean(vals),3),'max':max(vals)} if vals else None
    save('week10_stability.json',{'timestamp':datetime.now().isoformat(),'platform':platform.system(),'requested_minutes':minutes,'observed_seconds':round(time.monotonic()-started,2),'interrupted':interrupted,'samples':len(rows),'unhealthy_samples':failed,'distinct_heartbeats':len(unique),'logical_cpus':cpus,'resource_summary':summary,'result':'PASS observed stability' if rows and not failed and not interrupted and len(unique)>1 else 'INCOMPLETE or review required','limitations':'Normal workload observation, not saturation/load stress or physical Raspberry Pi test. CPU percent is fraction of total logical CPU capacity; RSS is summed per role, not unique memory. Dashboard process presence does not prove HTTP responsiveness.','samples_detail':rows})

if __name__=='__main__':
    parser=argparse.ArgumentParser(); parser.add_argument('mode',choices=['benchmark','stability']); parser.add_argument('--minutes',type=float,default=30); args=parser.parse_args()
    if args.mode=='benchmark': benchmark()
    else:
        if not 1<=args.minutes<=180: parser.error('--minutes must be 1 to 180')
        stability(args.minutes)
