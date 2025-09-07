import joblib
import scapy.all as scapy
import numpy as np
import time
import os

if not os.path.exists("/sys/class/net/eth0"):
    print("[Error] eth0 interface not found. Exiting.")
    exit(1)

try:
    model = joblib.load('model.pkl')
    print("Sniffer started on eth0...")
except Exception as e:
    print(f"[Error] Failed to load model: {e}")
    exit(1)

flows = {}
FLOW_TIMEOUT = 3

def get_flow_key(pkt):
    ip = pkt[scapy.IP]
    tcp = pkt[scapy.TCP]
    return (ip.src, ip.dst, tcp.sport, tcp.dport, ip.proto)

def update_flow(pkt):
    key = get_flow_key(pkt)
    now = time.time()

    if key not in flows:
        flows[key] = {
            'start': now,
            'last': now,
            'lengths': [],
            'flags': [],
            'ttl': [],
            'window': [],
            'count': 0
        }

    flow = flows[key]
    flow['last'] = now
    flow['count'] += 1
    flow['lengths'].append(pkt[scapy.IP].len)
    flow['flags'].append(pkt[scapy.TCP].flags)
    flow['ttl'].append(pkt[scapy.IP].ttl)
    flow['window'].append(pkt[scapy.TCP].window)

def expire_flows():
    now = time.time()
    expired = [k for k, v in flows.items() if now - v['last'] > FLOW_TIMEOUT]
    for key in expired:
        flow = flows.pop(key)
        features = np.array([[ 
            np.mean(flow['window']),
            np.mean(flow['lengths']),
            np.max(flow['lengths']),
            np.mean(flow['flags']),
            np.mean(flow['ttl']),
            flow['count'],
            flow['last'] - flow['start']
        ]])
        print(f"Expiring flow: {key} with {flow['count']} packets")
        print("Features:", features.tolist())
        try:
            pred = model.predict(features)
            label = 'SYN Flood' if pred[0] == 1 else 'Benign'
            timestamp = time.strftime('%Y-%m-%d %H:%M:%S', time.localtime(flow['last']))
            print(f"[{label}] {timestamp} | Flow from {key[0]} to {key[1]} ({flow['count']} packets, duration {flow['last'] - flow['start']:.2f}s)")
        except Exception as e:
            print(f"[Error] Failed to classify flow {key}: {e}")

def process(pkt):
    print("Packet received")
    if pkt.haslayer(scapy.TCP) and pkt.haslayer(scapy.IP):
        update_flow(pkt)
        expire_flows()

scapy.sniff(iface="eth0", filter="tcp", prn=process, store=0)