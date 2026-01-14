import time
import queue
import threading
import subprocess
import os
import joblib
import numpy as np

from scapy.all import sniff, IP, TCP, UDP, ICMP
from collections import defaultdict
from sklearn.ensemble import IsolationForest


WINDOW_SIZE = 5
FLOW_TIMEOUT = 30
BLOCK_THRESHOLD = 3
ALERT_DECAY = 60
MODEL_PATH = "ids_model.joblib"


APP_PORTS = {
    80: "HTTP",
    443: "HTTPS",
    21: "FTP",
    25: "SMTP",
}


# ===================== PACKET CAPTURE =====================

class PacketCapture:
    def __init__(self, max_queue=10000):
        self.q = queue.Queue(maxsize=max_queue)
        self.stop_event = threading.Event()

    def callback(self, pkt):
        if IP in pkt:
            try:
                self.q.put_nowait(pkt)
            except queue.Full:
                pass

    def start(self, iface):
        t = threading.Thread(
            target=lambda: sniff(
                iface=iface,
                prn=self.callback,
                store=0,
                stop_filter=lambda _: self.stop_event.is_set()
            ),
            daemon=True
        )
        t.start()

    def stop(self):
        self.stop_event.set()


# ===================== FLOW AGGREGATOR =====================

class FlowTable:
    def __init__(self):
        self.flows = defaultdict(lambda: {
            "packets": 0,
            "bytes": 0,
            "syn": 0,
            "rst": 0,
            "ports": set(),
            "start": time.time(),
            "last": time.time()
        })

    def _classify_app(self, dport):
        return APP_PORTS.get(dport, "OTHER")

    def _key(self, pkt):
        ip = pkt[IP]

        if TCP in pkt:
            dport = pkt[TCP].dport
            app = self._classify_app(dport)
            return (ip.src, ip.dst, dport, "TCP", app)

        if UDP in pkt:
            dport = pkt[UDP].dport
            app = self._classify_app(dport)
            return (ip.src, ip.dst, dport, "UDP", app)

        if ICMP in pkt:
            return (ip.src, ip.dst, 0, "ICMP", "ICMP")

        return None

    def update(self, pkt):
        key = self._key(pkt)
        if not key:
            return

        f = self.flows[key]
        f["packets"] += 1
        f["bytes"] += len(pkt)
        f["last"] = time.time()

        if key[3] == "TCP":
            tcp = pkt[TCP]
            f["ports"].add(tcp.dport)
            if tcp.flags & 0x02:
                f["syn"] += 1
            if tcp.flags & 0x04:
                f["rst"] += 1

    def extract_features(self):
        now = time.time()
        features = []

        for key, f in list(self.flows.items()):
            duration = max(now - f["start"], 1)

            feat = {
                "src": key[0],
                "dst": key[1],
                "dport": key[2],
                "proto": key[3],
                "app": key[4],
                "pkt_rate": f["packets"] / duration,
                "byte_rate": f["bytes"] / duration,
                "syn_ratio": f["syn"] / max(f["packets"], 1),
                "rst_ratio": f["rst"] / max(f["packets"], 1),
                "unique_ports": len(f["ports"]),
            }

            features.append(feat)

            if now - f["last"] > FLOW_TIMEOUT:
                del self.flows[key]

        return features


# ===================== DETECTION ENGINE =====================

class DetectionEngine:
    def __init__(self):
        self.model = IsolationForest(
            n_estimators=200,
            contamination=0.03,
            random_state=42
        )
        self.trained = False
        self.threshold = None

        if os.path.exists(MODEL_PATH):
            self.model, self.threshold = joblib.load(MODEL_PATH)
            self.trained = True
            print("[+] Loaded persisted ML model")

    def _vector(self, f):
        return [
            f["pkt_rate"],
            f["byte_rate"],
            f["syn_ratio"],
            f["rst_ratio"],
            f["unique_ports"]
        ]

    def train(self, feats):
        X = np.array([self._vector(f) for f in feats])
        self.model.fit(X)

        scores = self.model.decision_function(X)
        self.threshold = np.percentile(scores, 3)

        joblib.dump((self.model, self.threshold), MODEL_PATH)
        self.trained = True
        print("[+] ML baseline trained and saved")

    def detect(self, f):
        alerts = []

        # -------- Application-aware heuristics --------

        if f["app"] == "HTTP" and f["pkt_rate"] > 100:
            alerts.append(("HTTP_FLOOD", 0.8))

        if f["app"] == "HTTPS" and f["pkt_rate"] > 80:
            alerts.append(("HTTPS_ANOMALY", 0.7))

        if f["app"] == "FTP" and f["pkt_rate"] > 20:
            alerts.append(("FTP_BRUTE_FORCE", 0.85))

        if f["app"] == "SMTP" and f["pkt_rate"] > 30:
            alerts.append(("SMTP_FLOOD", 0.9))

        # -------- Generic TCP heuristics --------

        if f["proto"] == "TCP":
            if f["syn_ratio"] > 0.8 and f["pkt_rate"] > 50:
                alerts.append(("SYN_FLOOD", 0.9))

            if f["unique_ports"] > 20 and f["pkt_rate"] > 10:
                alerts.append(("PORT_SCAN", 0.85))

        # -------- ML anomaly detection --------

        if self.trained:
            score = self.model.decision_function(
                np.array([self._vector(f)])
            )[0]

            if score < self.threshold:
                alerts.append(("ANOMALY", abs(score)))

        return alerts


# ===================== IPS ENGINE =====================

class IPS:
    def __init__(self, enabled=False):
        self.enabled = enabled
        self.blocked = set()

    def block(self, ip):
        if ip in self.blocked:
            return

        self.blocked.add(ip)
        print(f"[!] Blocking {ip}")

        if self.enabled:
            subprocess.run(
                ["iptables", "-A", "INPUT", "-s", ip, "-j", "DROP"],
                stderr=subprocess.DEVNULL
            )


# ===================== ALERTING =====================

class AlertManager:
    def __init__(self):
        self.counter = defaultdict(int)
        self.last_seen = defaultdict(float)
        self.total_alerts = 0

    def handle(self, src, alerts):
        now = time.time()

        if now - self.last_seen[src] > ALERT_DECAY:
            self.counter[src] = 0

        for a, conf in alerts:
            self.counter[src] += 1
            self.total_alerts += 1
            self.last_seen[src] = now
            print(f"[ALERT] {a} from {src} ({conf:.2f})")


# ===================== MAIN IDS =====================

class RealIDS:
    def __init__(self, iface="lo", ips=False):
        self.capture = PacketCapture()
        self.flows = FlowTable()
        self.detector = DetectionEngine()
        self.alerts = AlertManager()
        self.ips = IPS(enabled=ips)
        self.iface = iface

    def start(self, train_time=60):
        print(f"[+] IDS running on {self.iface}")
        self.capture.start(self.iface)

        baseline = []
        window_start = time.time()
        training_start = time.time()

        try:
            while True:
                try:
                    pkt = self.capture.q.get(timeout=1)
                    self.flows.update(pkt)
                except queue.Empty:
                    pass

                if time.time() - window_start >= WINDOW_SIZE:
                    feats = self.flows.extract_features()

                    if not self.detector.trained:
                        baseline.extend(feats)
                        if time.time() - training_start >= train_time:
                            self.detector.train(baseline)
                    else:
                        for f in feats:
                            alerts = self.detector.detect(f)
                            if alerts:
                                self.alerts.handle(f["src"], alerts)
                                if self.alerts.counter[f["src"]] >= BLOCK_THRESHOLD:
                                    self.ips.block(f["src"])

                    window_start = time.time()

        except KeyboardInterrupt:
            print("\n[+] IDS stopped")
            print(f"[+] Total alerts: {self.alerts.total_alerts}")
            self.capture.stop()


if __name__ == "__main__":
    ids = RealIDS(iface="lo", ips=False)
    ids.start()
