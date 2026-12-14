"""
generate_synthetic_ids2018.py
Generates a realistic synthetic CIC-IDS2018-format dataset.
Run: python generate_synthetic_ids2018.py
Output: synthetic_training_data.csv (~80MB, balanced attacks)
"""
import numpy as np
import pandas as pd
import random
from datetime import datetime, timedelta

np.random.seed(42)
random.seed(42)

def rand_ip():
    return f"{random.randint(1,254)}.{random.randint(0,254)}.{random.randint(0,254)}.{random.randint(1,254)}"

PROFILES = {
    'Benign':                   dict(dur=(1000000,500000), fwd=(20,10), bwd=(18,8), tlfwd=(5000,2000), tlbwd=(4500,1800), byts=(8000,3000), pkts=(50,20), syn=0,fin=1,rst=0,psh=1,ack=1,ifw=(65535,100),ibw=(65535,100)),
    'DDoS attacks-LOIC-HTTP':   dict(dur=(500,200),fwd=(200,50),bwd=(5,3),tlfwd=(80000,20000),tlbwd=(500,200),byts=(500000,100000),pkts=(2000,500),syn=0,fin=0,rst=0,psh=0,ack=1,ifw=(8192,100),ibw=(0,0)),
    'DDoS attacks-HOIC':        dict(dur=(300,100),fwd=(300,80),bwd=(3,2),tlfwd=(120000,30000),tlbwd=(200,100),byts=(800000,200000),pkts=(3000,800),syn=0,fin=0,rst=0,psh=0,ack=1,ifw=(8192,50),ibw=(0,0)),
    'DDOS attack-HOIC':         dict(dur=(400,150),fwd=(250,70),bwd=(4,2),tlfwd=(100000,25000),tlbwd=(300,150),byts=(700000,150000),pkts=(2500,600),syn=0,fin=0,rst=0,psh=0,ack=1,ifw=(8192,50),ibw=(0,0)),
    'DDOS attack-LOIC-UDP':     dict(dur=(200,80),fwd=(500,100),bwd=(0,0),tlfwd=(32000,8000),tlbwd=(0,0),byts=(1000000,300000),pkts=(5000,1000),syn=0,fin=0,rst=0,psh=0,ack=0,ifw=(-1,0),ibw=(-1,0)),
    'DoS attacks-Hulk':         dict(dur=(1000,300),fwd=(100,30),bwd=(2,1),tlfwd=(50000,15000),tlbwd=(100,50),byts=(300000,80000),pkts=(1000,300),syn=0,fin=0,rst=1,psh=0,ack=1,ifw=(8192,100),ibw=(0,0)),
    'DoS attacks-SlowHTTPTest': dict(dur=(10000000,2000000),fwd=(5,2),bwd=(3,1),tlfwd=(500,200),tlbwd=(300,100),byts=(50,20),pkts=(1,0.5),syn=1,fin=0,rst=0,psh=1,ack=1,ifw=(8192,100),ibw=(229,50)),
    'DoS attacks-Slowloris':    dict(dur=(12000000,3000000),fwd=(3,1),bwd=(2,1),tlfwd=(300,100),tlbwd=(200,80),byts=(30,10),pkts=(0.5,0.2),syn=1,fin=0,rst=0,psh=1,ack=1,ifw=(8192,50),ibw=(229,50)),
    'DoS attacks-GoldenEye':    dict(dur=(800,200),fwd=(150,40),bwd=(2,1),tlfwd=(60000,15000),tlbwd=(80,30),byts=(400000,100000),pkts=(1500,400),syn=0,fin=0,rst=1,psh=0,ack=1,ifw=(8192,50),ibw=(0,0)),
    'Brute Force -Web':         dict(dur=(50000,20000),fwd=(8,3),bwd=(6,2),tlfwd=(2000,500),tlbwd=(1500,400),byts=(5000,1500),pkts=(20,8),syn=1,fin=1,rst=0,psh=1,ack=1,ifw=(8192,100),ibw=(229,50)),
    'Brute Force -XSS':         dict(dur=(60000,25000),fwd=(10,4),bwd=(7,3),tlfwd=(3000,800),tlbwd=(2000,500),byts=(6000,2000),pkts=(25,10),syn=1,fin=1,rst=0,psh=1,ack=1,ifw=(8192,100),ibw=(229,50)),
    'SQL Injection':            dict(dur=(80000,30000),fwd=(12,5),bwd=(8,3),tlfwd=(4000,1000),tlbwd=(3000,800),byts=(7000,2000),pkts=(30,12),syn=1,fin=1,rst=0,psh=1,ack=1,ifw=(8192,100),ibw=(229,50)),
    'FTP-BruteForce':           dict(dur=(200000,80000),fwd=(6,2),bwd=(4,2),tlfwd=(800,200),tlbwd=(600,150),byts=(3000,800),pkts=(15,5),syn=1,fin=1,rst=0,psh=0,ack=1,ifw=(8192,100),ibw=(229,50)),
    'SSH-Bruteforce':           dict(dur=(300000,100000),fwd=(7,3),bwd=(5,2),tlfwd=(1000,300),tlbwd=(800,200),byts=(3500,1000),pkts=(18,7),syn=1,fin=1,rst=0,psh=0,ack=1,ifw=(8192,100),ibw=(229,50)),
    'Infiltration':             dict(dur=(5000000,1000000),fwd=(50,20),bwd=(40,15),tlfwd=(20000,5000),tlbwd=(15000,4000),byts=(10000,3000),pkts=(100,40),syn=1,fin=1,rst=0,psh=1,ack=1,ifw=(65535,100),ibw=(65535,100)),
    'Bot':                      dict(dur=(2000000,500000),fwd=(30,12),bwd=(25,10),tlfwd=(8000,2000),tlbwd=(6000,1500),byts=(7000,2000),pkts=(60,25),syn=1,fin=1,rst=0,psh=1,ack=1,ifw=(65535,100),ibw=(65535,100)),
}

CLASS_COUNTS = {
    'Benign':50000,'DDoS attacks-LOIC-HTTP':15000,'DDoS attacks-HOIC':15000,
    'DDOS attack-HOIC':10000,'DDOS attack-LOIC-UDP':10000,'DoS attacks-Hulk':12000,
    'DoS attacks-SlowHTTPTest':10000,'DoS attacks-Slowloris':10000,'DoS attacks-GoldenEye':10000,
    'Brute Force -Web':8000,'Brute Force -XSS':8000,'SQL Injection':7000,
    'FTP-BruteForce':8000,'SSH-Bruteforce':8000,'Infiltration':6000,'Bot':6000,
}

base_ts = datetime(2018, 2, 28, 8, 0, 0)
all_rows = []

for label, count in CLASS_COUNTS.items():
    p = PROFILES[label]
    print(f"  Generating {label}: {count:,} rows")
    for _ in range(count):
        ts    = base_ts + timedelta(seconds=random.randint(0,86400))
        dur   = max(0, np.random.normal(*p['dur']))
        fwd   = max(1, int(np.random.normal(*p['fwd'])))
        bwd   = max(0, int(np.random.normal(*p['bwd'])))
        tlfwd = max(0, np.random.normal(*p['tlfwd']))
        tlbwd = max(0, np.random.normal(*p['tlbwd']))
        fm    = tlfwd/fwd if fwd>0 else 0
        bm    = tlbwd/bwd if bwd>0 else 0
        iat   = dur/(fwd+bwd+1)
        ifw   = max(-1, int(np.random.normal(*p['ifw'])))
        ibw   = max(-1, int(np.random.normal(*p['ibw'])))
        pm    = (tlfwd+tlbwd)/(fwd+bwd+1)
        proto = 17 if 'UDP' in label else 6
        src_ip=rand_ip(); dst_ip=rand_ip()
        src_port=random.randint(1024,65535)
        dst_port=random.choice([80,443,22,21,8080,3389])
        byts  = max(0, np.random.normal(*p['byts']))
        pkts  = max(0, np.random.normal(*p['pkts']))

        all_rows.append({
            'Flow ID':f'{src_ip}-{dst_ip}-{src_port}-{dst_port}-{proto}',
            'Src IP':src_ip,'Src Port':src_port,'Dst IP':dst_ip,'Dst Port':dst_port,
            'Protocol':proto,'Timestamp':ts.strftime('%d/%m/%Y %H:%M:%S'),
            'Flow Duration':round(dur),'Tot Fwd Pkts':fwd,'Tot Bwd Pkts':bwd,
            'TotLen Fwd Pkts':round(tlfwd,2),'TotLen Bwd Pkts':round(tlbwd,2),
            'Fwd Pkt Len Max':round(fm*1.5,2),'Fwd Pkt Len Min':round(fm*0.4,2),
            'Fwd Pkt Len Mean':round(fm,2),'Fwd Pkt Len Std':round(fm*0.3,2),
            'Bwd Pkt Len Max':round(bm*1.5,2),'Bwd Pkt Len Min':round(bm*0.4,2),
            'Bwd Pkt Len Mean':round(bm,2),'Bwd Pkt Len Std':round(bm*0.3,2),
            'Flow Byts/s':round(byts,4),'Flow Pkts/s':round(pkts,4),
            'Flow IAT Mean':round(iat,2),'Flow IAT Std':round(iat*0.5,2),
            'Flow IAT Max':round(iat*3,2),'Flow IAT Min':round(max(0,iat*0.1),2),
            'Fwd IAT Tot':round(dur*0.6,2),'Fwd IAT Mean':round(iat*0.6,2),
            'Fwd IAT Std':round(iat*0.3,2),'Fwd IAT Max':round(iat*1.8,2),'Fwd IAT Min':0,
            'Bwd IAT Tot':round(dur*0.4,2),'Bwd IAT Mean':round(iat*0.4,2),
            'Bwd IAT Std':round(iat*0.2,2),'Bwd IAT Max':round(iat*1.2,2),'Bwd IAT Min':0,
            'Fwd PSH Flags':p['psh'],'Bwd PSH Flags':0,'Fwd URG Flags':0,'Bwd URG Flags':0,
            'Fwd Header Len':fwd*20,'Bwd Header Len':bwd*20,
            'Fwd Pkts/s':round(fwd/(dur/1e6+1e-9),4),'Bwd Pkts/s':round(bwd/(dur/1e6+1e-9),4),
            'Pkt Len Min':round(min(fm,bm)*0.4,2),'Pkt Len Max':round(max(fm,bm)*1.6,2),
            'Pkt Len Mean':round(pm,2),'Pkt Len Std':round(pm*0.4,2),'Pkt Len Var':round((pm*0.4)**2,2),
            'FIN Flag Cnt':p['fin'],'SYN Flag Cnt':p['syn'],'RST Flag Cnt':p['rst'],
            'PSH Flag Cnt':p['psh'],'ACK Flag Cnt':p['ack'],'URG Flag Cnt':0,
            'CWE Flag Count':0,'ECE Flag Cnt':0,
            'Down/Up Ratio':round(bwd/(fwd+1e-9),4),
            'Pkt Size Avg':round(pm,2),'Fwd Seg Size Avg':round(fm,2),'Bwd Seg Size Avg':round(bm,2),
            'Fwd Byts/b Avg':0,'Fwd Pkts/b Avg':0,'Fwd Blk Rate Avg':0,
            'Bwd Byts/b Avg':0,'Bwd Pkts/b Avg':0,'Bwd Blk Rate Avg':0,
            'Subflow Fwd Pkts':fwd,'Subflow Fwd Byts':round(tlfwd,2),
            'Subflow Bwd Pkts':bwd,'Subflow Bwd Byts':round(tlbwd,2),
            'Init Fwd Win Byts':ifw,'Init Bwd Win Byts':ibw,
            'Fwd Act Data Pkts':max(0,fwd-1),'Fwd Seg Size Min':8,
            'Active Mean':round(iat*2,2),'Active Std':round(iat*0.5,2),
            'Active Max':round(iat*3,2),'Active Min':round(max(0,iat*0.1),2),
            'Idle Mean':round(iat*5,2),'Idle Std':round(iat,2),
            'Idle Max':round(iat*10,2),'Idle Min':round(max(0,iat*0.5),2),
            'Label':label,
        })

print(f"\nTotal rows: {len(all_rows):,}")
df = pd.DataFrame(all_rows).sample(frac=1,random_state=42).reset_index(drop=True)
out = 'synthetic_training_data.csv'
df.to_csv(out, index=False)
import os
sz = os.path.getsize(out)/1024/1024
print(f"✅ Saved: {out}  ({sz:.1f} MB)")
print(f"   Shape: {df.shape}")
print(f"\nLabel counts:\n{df.Label.value_counts().to_string()}")
