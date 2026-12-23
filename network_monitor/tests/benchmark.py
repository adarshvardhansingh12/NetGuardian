"""Reproducible synthetic holdout benchmark; not real-world attack accuracy."""
import json, time, platform
from pathlib import Path
import numpy as np, sklearn
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.preprocessing import StandardScaler
from sklearn.pipeline import make_pipeline
from sklearn.metrics import confusion_matrix, precision_score, recall_score, f1_score, accuracy_score

def run():
    rng=np.random.default_rng(2026)
    def normal(n):
        b=np.clip(rng.normal(100000,18000,n),30000,None)
        return np.column_stack([b,np.clip(b/rng.normal(950,100,n),1,None),rng.integers(2,9,n),rng.integers(8,20,n)])
    train=normal(500); test=normal(200)
    spikes=normal(50); spikes[:,0]*=rng.uniform(4,10,50);spikes[:,1]*=rng.uniform(3,8,50)
    dests=normal(50);dests[:,2]=rng.integers(25,70,50)
    X=np.concatenate([test,spikes,dests]); y=np.r_[np.zeros(200,int),np.ones(100,int)]
    result={'environment':{'python':platform.python_version(),'sklearn':sklearn.__version__,'numpy':np.__version__,'platform':platform.system()},'seed':2026,'training_normal':500,'holdout_normal':200,'holdout_volume_spikes':50,'holdout_destination_outliers':50,'models':{}}
    for name, model in [('Isolation Forest',IsolationForest(n_estimators=100,contamination=.05,random_state=42,n_jobs=1)),('One-Class SVM (comparison only)',make_pipeline(StandardScaler(),OneClassSVM(nu=.05,gamma='scale')))]:
        t=time.perf_counter();model.fit(train);fit=time.perf_counter()-t;t=time.perf_counter();pred=(model.predict(X)==-1).astype(int);elapsed=time.perf_counter()-t
        tn,fp,fn,tp=confusion_matrix(y,pred,labels=[0,1]).ravel()
        result['models'][name]={'true_negative':int(tn),'false_positive':int(fp),'false_negative':int(fn),'true_positive':int(tp),'accuracy':float(accuracy_score(y,pred)),'precision':float(precision_score(y,pred,zero_division=0)),'recall':float(recall_score(y,pred,zero_division=0)),'f1':float(f1_score(y,pred,zero_division=0)),'false_positive_rate':float(fp/(fp+tn)),'fit_seconds':round(fit,5),'batch_300_prediction_seconds':round(elapsed,5)}
    return result
if __name__=='__main__': print(json.dumps(run(),indent=2))
