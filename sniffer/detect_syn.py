import joblib
import scapy.all as scapy
import numpy as np

model = joblib.load('model.pkl')

def extract_features(pkt):
    if pkt.haslayer(scapy.TCP) and pkt.haslayer(scapy.IP):
        tcp = pkt[scapy.TCP]
        ip = pkt[scapy.IP]
        return np.array([[
            ip.len,
            tcp.window,
            tcp.flags,
            ip.ttl,
            ip.proto
        ]])
    return None

def classify(pkt):
    features = extract_features(pkt)
    if features is not None:
        pred = model.predict(features)
        label = 'SYN Flood' if pred[0] == 1 else 'Benign'
        print(f"[{label}] Packet from {pkt[scapy.IP].src} to {pkt[scapy.IP].dst}")

scapy.sniff(filter="tcp", prn=classify, store=0)