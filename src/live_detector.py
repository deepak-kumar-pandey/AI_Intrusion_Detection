import argparse
import os
import queue
import threading
import time
from collections import defaultdict, deque
from datetime import datetime

import joblib
import numpy as np
import pandas as pd
from scapy.all import conf, get_if_list, sniff
from scapy.layers.inet import IP, TCP, UDP

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
MODEL_DIR = os.path.join(BASE_DIR, '..', 'models')

FLOW_TIMEOUT_SECONDS = 60.0
IDLE_THRESHOLD_US = 1_000_000.0  # 1 second gap counts as an active/idle transition
CLASSIFY_EVERY_N_PKTS = 5
CLASSIFY_INTERVAL_SECONDS = 1.0
MAX_ACTIVE_FLOWS = 10_000
QUEUE_MAX_SIZE = 5_000

# Hybrid volumetric/behavioral thresholds (catches live attacks not seen in CICIDS2017)
DOS_MIN_PACKETS = 50
DOS_MIN_PPS = 500.0
PORT_SCAN_WINDOW_SECONDS = 10.0
PORT_SCAN_MIN_PORTS = 15

active_flows = {}
port_scan_tracker = defaultdict(deque)  # (src_ip, dst_ip) -> deque[(timestamp, dst_port)]
flow_queue = queue.Queue(maxsize=QUEUE_MAX_SIZE)
stop_event = threading.Event()
last_eviction_time = time.time()


def _stats(values: list[float]) -> tuple[float, float, float, float]:
    """Return (mean, std, max, min) for a numeric list, or zeros if empty."""
    if not values:
        return 0.0, 0.0, 0.0, 0.0
    arr = np.asarray(values, dtype=np.float64)
    return float(arr.mean()), float(arr.std()), float(arr.max()), float(arr.min())


def _canonical_flow_key(src_ip, dst_ip, src_port, dst_port, proto):
    ep1 = (src_ip, src_port)
    ep2 = (dst_ip, dst_port)
    if ep1 <= ep2:
        return (ep1, ep2, proto)
    return (ep2, ep1, proto)


def _evict_expired_flows(now: float):
    global last_eviction_time
    if now - last_eviction_time < 5.0 and len(active_flows) < MAX_ACTIVE_FLOWS:
        return
    last_eviction_time = now

    expired = [k for k, f in active_flows.items() if now - f['last_time'] > FLOW_TIMEOUT_SECONDS]
    for k in expired:
        del active_flows[k]

    if len(active_flows) > MAX_ACTIVE_FLOWS:
        oldest = sorted(active_flows.items(), key=lambda kv: kv[1]['last_time'])
        for k, _ in oldest[: len(active_flows) - MAX_ACTIVE_FLOWS]:
            del active_flows[k]

    # Prune stale port-scan history
    cutoff = now - PORT_SCAN_WINDOW_SECONDS
    stale_keys = []
    for pair, dq in port_scan_tracker.items():
        while dq and dq[0][0] < cutoff:
            dq.popleft()
        if not dq:
            stale_keys.append(pair)
    for pair in stale_keys:
        del port_scan_tracker[pair]


def _get_header_len(packet) -> int:
    if TCP in packet:
        return int(packet[TCP].dataofs * 4) if packet[TCP].dataofs is not None else 20
    if UDP in packet:
        return 8
    return 0


def _get_payload_len(packet) -> int:
    if TCP in packet:
        return len(packet[TCP].payload)
    if UDP in packet:
        return len(packet[UDP].payload)
    return max(0, len(packet[IP]) - (packet[IP].ihl * 4))


def _check_heuristics(src_ip, dst_ip, dst_port, now, fwd_pkts, bwd_pkts, flow_pps):
    """Return (label, reason, confidence) if a live volumetric/scan rule triggers."""
    # 1. Port scan detection across flows
    pair = (src_ip, dst_ip)
    dq = port_scan_tracker[pair]
    dq.append((now, dst_port))
    cutoff = now - PORT_SCAN_WINDOW_SECONDS
    while dq and dq[0][0] < cutoff:
        dq.popleft()
    unique_ports = len({p for _, p in dq})
    if unique_ports >= PORT_SCAN_MIN_PORTS:
        return (
            "Port Scanning",
            f"RULE: {unique_ports} ports/{int(PORT_SCAN_WINDOW_SECONDS)}s",
            100.0,
        )

    # 2. High-rate one-way volumetric flood (DoS)
    if fwd_pkts >= DOS_MIN_PACKETS and flow_pps >= DOS_MIN_PPS and bwd_pkts <= max(2, fwd_pkts // 20):
        return (
            "DoS",
            f"RULE: {flow_pps:.0f} pkt/s",
            100.0,
        )

    return None


def extract_flow_features(packet, feature_names: list[str]) -> tuple | None:
    if IP not in packet:
        return None

    now = time.time()
    _evict_expired_flows(now)

    src_ip = packet[IP].src
    dst_ip = packet[IP].dst
    if TCP in packet:
        proto = "TCP"
        src_port = int(packet[TCP].sport)
        dst_port = int(packet[TCP].dport)
        flags = int(packet[TCP].flags)
        tcp_win = int(packet[TCP].window)
    elif UDP in packet:
        proto = "UDP"
        src_port = int(packet[UDP].sport)
        dst_port = int(packet[UDP].dport)
        flags = 0
        tcp_win = 0
    else:
        proto = "OTHER"
        src_port = 0
        dst_port = 0
        flags = 0
        tcp_win = 0

    pkt_len = float(len(packet))
    hdr_len = float(_get_header_len(packet))
    payload_len = float(_get_payload_len(packet))
    key = _canonical_flow_key(src_ip, dst_ip, src_port, dst_port, proto)

    if key not in active_flows:
        active_flows[key] = {
            'init_ip': src_ip,
            'init_port': src_port,
            'dst_ip': dst_ip,
            'dst_port': dst_port,
            'proto': proto,
            'start_time': now,
            'last_time': now,
            'last_classified': 0.0,
            'last_fwd_time': None,
            'last_bwd_time': None,
            'fwd_lengths': [],
            'bwd_lengths': [],
            'all_lengths': [],
            'flow_iats': [],
            'fwd_iats': [],
            'bwd_iats': [],
            'fwd_hdr_bytes': 0.0,
            'bwd_hdr_bytes': 0.0,
            'fwd_act_data_pkts': 0,
            'fwd_min_seg_size': hdr_len,
            'fin_count': 0,
            'psh_count': 0,
            'ack_count': 0,
            'init_win_fwd': tcp_win if proto == "TCP" else 0,
            'init_win_bwd': 0,
            'active_times': [],
            'idle_times': [],
            'active_start': now,
        }

    flow = active_flows[key]
    is_fwd = (src_ip == flow['init_ip'] and src_port == flow['init_port'])

    if flow['all_lengths']:
        iat_us = (now - flow['last_time']) * 1_000_000.0
        flow['flow_iats'].append(iat_us)
        if iat_us > IDLE_THRESHOLD_US:
            active_dur = (flow['last_time'] - flow['active_start']) * 1_000_000.0
            if active_dur > 0:
                flow['active_times'].append(active_dur)
            flow['idle_times'].append(iat_us)
            flow['active_start'] = now

    flow['last_time'] = now
    flow['all_lengths'].append(pkt_len)

    if proto == "TCP":
        if flags & 0x01:
            flow['fin_count'] += 1
        if flags & 0x08:
            flow['psh_count'] += 1
        if flags & 0x10:
            flow['ack_count'] += 1

    if is_fwd:
        if flow['last_fwd_time'] is not None:
            flow['fwd_iats'].append((now - flow['last_fwd_time']) * 1_000_000.0)
        flow['last_fwd_time'] = now
        flow['fwd_lengths'].append(pkt_len)
        flow['fwd_hdr_bytes'] += hdr_len
        if payload_len > 0:
            flow['fwd_act_data_pkts'] += 1
        if hdr_len > 0 and (flow['fwd_min_seg_size'] == 0 or hdr_len < flow['fwd_min_seg_size']):
            flow['fwd_min_seg_size'] = hdr_len
    else:
        if flow['last_bwd_time'] is not None:
            flow['bwd_iats'].append((now - flow['last_bwd_time']) * 1_000_000.0)
        flow['last_bwd_time'] = now
        if not flow['bwd_lengths'] and proto == "TCP":
            flow['init_win_bwd'] = tcp_win
        flow['bwd_lengths'].append(pkt_len)
        flow['bwd_hdr_bytes'] += hdr_len

    total_pkts = len(flow['all_lengths'])
    duration_us = max((flow['last_time'] - flow['start_time']) * 1_000_000.0, 0.0)
    duration_s = max(duration_us / 1_000_000.0, 1e-6)
    flow_pps = float(total_pkts) / duration_s

    rule_hit = _check_heuristics(
        flow['init_ip'],
        flow['dst_ip'],
        flow['dst_port'],
        now,
        len(flow['fwd_lengths']),
        len(flow['bwd_lengths']),
        flow_pps,
    )

    should_classify = (
        rule_hit is not None
        or total_pkts == 1
        or total_pkts % CLASSIFY_EVERY_N_PKTS == 0
        or (now - flow['last_classified']) >= CLASSIFY_INTERVAL_SECONDS
    )
    if not should_classify:
        return None

    flow['last_classified'] = now

    fwd_mean, fwd_std, fwd_max, fwd_min = _stats(flow['fwd_lengths'])
    bwd_mean, bwd_std, bwd_max, bwd_min = _stats(flow['bwd_lengths'])
    all_mean, all_std, all_max, all_min = _stats(flow['all_lengths'])
    flow_iat_mean, flow_iat_std, flow_iat_max, flow_iat_min = _stats(flow['flow_iats'])
    fwd_iat_mean, fwd_iat_std, fwd_iat_max, fwd_iat_min = _stats(flow['fwd_iats'])
    bwd_iat_mean, bwd_iat_std, bwd_iat_max, bwd_iat_min = _stats(flow['bwd_iats'])
    act_mean, _, act_max, act_min = _stats(flow['active_times'])
    idle_mean, _, idle_max, idle_min = _stats(flow['idle_times'])

    total_bytes = float(sum(flow['all_lengths']))
    fwd_bytes = float(sum(flow['fwd_lengths']))

    feature_values = {
        "Destination Port": float(flow['dst_port']),
        "Flow Duration": duration_us,
        "Total Fwd Packets": float(len(flow['fwd_lengths'])),
        "Total Length of Fwd Packets": fwd_bytes,
        "Fwd Packet Length Max": fwd_max,
        "Fwd Packet Length Min": fwd_min,
        "Fwd Packet Length Mean": fwd_mean,
        "Fwd Packet Length Std": fwd_std,
        "Bwd Packet Length Max": bwd_max,
        "Bwd Packet Length Min": bwd_min,
        "Bwd Packet Length Mean": bwd_mean,
        "Bwd Packet Length Std": bwd_std,
        "Flow Bytes/s": total_bytes / duration_s,
        "Flow Packets/s": flow_pps,
        "Flow IAT Mean": flow_iat_mean,
        "Flow IAT Std": flow_iat_std,
        "Flow IAT Max": flow_iat_max,
        "Flow IAT Min": flow_iat_min,
        "Fwd IAT Total": float(sum(flow['fwd_iats'])),
        "Fwd IAT Mean": fwd_iat_mean,
        "Fwd IAT Std": fwd_iat_std,
        "Fwd IAT Max": fwd_iat_max,
        "Fwd IAT Min": fwd_iat_min,
        "Bwd IAT Total": float(sum(flow['bwd_iats'])),
        "Bwd IAT Mean": bwd_iat_mean,
        "Bwd IAT Std": bwd_iat_std,
        "Bwd IAT Max": bwd_iat_max,
        "Bwd IAT Min": bwd_iat_min,
        "Fwd Header Length": flow['fwd_hdr_bytes'],
        "Bwd Header Length": flow['bwd_hdr_bytes'],
        "Fwd Packets/s": float(len(flow['fwd_lengths'])) / duration_s,
        "Bwd Packets/s": float(len(flow['bwd_lengths'])) / duration_s,
        "Min Packet Length": all_min,
        "Max Packet Length": all_max,
        "Packet Length Mean": all_mean,
        "Packet Length Std": all_std,
        "Packet Length Variance": all_std ** 2,
        "FIN Flag Count": float(flow['fin_count']),
        "PSH Flag Count": float(flow['psh_count']),
        "ACK Flag Count": float(flow['ack_count']),
        "Average Packet Size": total_bytes / float(total_pkts),
        "Subflow Fwd Bytes": fwd_bytes,
        "Init_Win_bytes_forward": float(flow['init_win_fwd']),
        "Init_Win_bytes_backward": float(flow['init_win_bwd']),
        "act_data_pkt_fwd": float(flow['fwd_act_data_pkts']),
        "min_seg_size_forward": float(flow['fwd_min_seg_size']),
        "Active Mean": act_mean,
        "Active Max": act_max,
        "Active Min": act_min,
        "Idle Mean": idle_mean,
        "Idle Max": idle_max,
        "Idle Min": idle_min,
    }

    row = {col: feature_values.get(col, 0.0) for col in feature_names}
    return (flow['init_ip'], flow['dst_ip'], flow['dst_port'], flow['proto'], total_pkts, row, rule_hit)


def inference_worker(model, scaler, label_encoder, feature_names):
    RED = "\033[91m"
    GREEN = "\033[92m"
    YELLOW = "\033[93m"
    RESET = "\033[0m"

    while not stop_event.is_set() or not flow_queue.empty():
        try:
            src_ip, dst_ip, dst_port, proto, pkt_count, feature_dict, rule_hit = flow_queue.get(timeout=0.5)
        except queue.Empty:
            continue

        if rule_hit is not None:
            attack_label, source_tag, confidence = rule_hit
        else:
            df_features = pd.DataFrame([feature_dict], columns=feature_names)
            df_features = df_features.replace([np.inf, -np.inf], np.nan).fillna(0.0)
            scaled_vector = scaler.transform(df_features)

            probs = model.predict_proba(scaled_vector)[0]
            pred_idx = int(np.argmax(probs))
            confidence = float(probs[pred_idx]) * 100.0
            attack_label = label_encoder.inverse_transform([pred_idx])[0]
            source_tag = "ML"

        timestamp = datetime.now().strftime("%H:%M:%S")
        if attack_label == "Normal Traffic":
            print(
                f"[{timestamp}] {GREEN}[NORMAL]{RESET} ({confidence:5.1f}% {source_tag}) "
                f"{proto:<5} | {src_ip} -> {dst_ip}:{dst_port} | pkts={pkt_count}"
            )
        else:
            print(
                f"[{timestamp}] {RED}[ALERT - {attack_label.upper()}]{RESET} ({confidence:5.1f}% {source_tag}) "
                f"{YELLOW}{proto:<5}{RESET} | {src_ip} -> {dst_ip}:{dst_port} | pkts={pkt_count}"
            )
        flow_queue.task_done()


def list_interfaces():
    print("Available network interfaces:")
    for idx, name in enumerate(get_if_list()):
        marker = " (default)" if name == str(conf.iface) else ""
        print(f"  [{idx}] {name}{marker}")


def main():
    parser = argparse.ArgumentParser(
        description="Hybrid AI + Heuristic Real-Time Network Intrusion Detector"
    )
    parser.add_argument("--list-ifaces", action="store_true", help="List available capture interfaces and exit.")
    parser.add_argument("--iface", default=None, help="Network interface name to sniff (e.g. \\Device\\NPF_Loopback).")
    args = parser.parse_args()

    if args.list_ifaces:
        list_interfaces()
        return

    print("Loading detection artifacts...")
    model = joblib.load(os.path.join(MODEL_DIR, 'random_forest_model.pkl'))
    scaler = joblib.load(os.path.join(MODEL_DIR, 'scaler.pkl'))
    label_encoder = joblib.load(os.path.join(MODEL_DIR, 'label_encoder.pkl'))
    feature_names = joblib.load(os.path.join(MODEL_DIR, 'feature_names.pkl'))
    print("Artifacts loaded successfully.\n")

    selected_iface = args.iface or conf.iface
    print("=" * 76)
    print("   AI INTRUSION DETECTION SYSTEM — HYBRID LIVE MONITOR (ML + RULES)")
    print("=" * 76)
    print(f"Interface : {selected_iface}")
    print(f"Rules     : DoS (>={DOS_MIN_PACKETS} pkts & >={DOS_MIN_PPS:.0f} pkt/s) | Port Scan (>={PORT_SCAN_MIN_PORTS} ports/{int(PORT_SCAN_WINDOW_SECONDS)}s)")
    print("Listening... (Press Ctrl+C to stop)\n")

    def enqueue_packet(packet):
        item = extract_flow_features(packet, feature_names)
        if item is None:
            return
        try:
            flow_queue.put_nowait(item)
        except queue.Full:
            pass

    worker = threading.Thread(
        target=inference_worker,
        args=(model, scaler, label_encoder, feature_names),
        daemon=True,
    )
    worker.start()

    try:
        sniff(iface=args.iface, prn=enqueue_packet, store=False)
    except KeyboardInterrupt:
        print("\n[!] Live detection stopped by user.")
    except PermissionError:
        print("\n[!] Error: Administrative privileges required to capture packets.")
    finally:
        stop_event.set()
        worker.join(timeout=2.0)


if __name__ == "__main__":
    main()
