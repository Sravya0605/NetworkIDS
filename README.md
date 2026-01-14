# Real-Time Network Intrusion Detection System (IDS)

This project is a lightweight, real-time Network Intrusion Detection System (IDS) implemented in Python.
It captures live TCP traffic, aggregates packets into flows, extracts statistical features, and detects malicious activity using a combination of rule-based heuristics and unsupervised machine learning.

The system can optionally operate as an Intrusion Prevention System (IPS) by blocking malicious IP addresses using firewall rules.

---

## Overview

The IDS follows a traditional network security pipeline:

1. Capture packets from a network interface
2. Aggregate packets into flows
3. Extract flow-level features
4. Train a baseline model on benign traffic
5. Detect suspicious or anomalous behavior
6. Alert or block offending sources

The design emphasizes simplicity, transparency, and explainability over payload inspection or signature databases.

---

## Features

- Live TCP packet capture
- Flow-based traffic aggregation
- Sliding time-window analysis
- Rule-based detection (SYN flood, port scanning)
- Machine learning anomaly detection using Isolation Forest
- Unsupervised baseline training
- Optional IPS mode using iptables
- Alert decay to reduce repeated noise

---

## Detection Methods

### Rule-Based Detection

Heuristic rules are applied to detect common attack patterns:

- SYN Flood: High packet rate combined with a high SYN-to-packet ratio
- Port Scan: High packet rate across many unique destination ports

### Machine Learning Detection

An Isolation Forest model is trained on flow statistics collected during an initial baseline period.
Flows that significantly deviate from learned normal behavior are flagged as anomalies.

Both approaches operate simultaneously to improve detection reliability.

---

## Project Structure
.
├── IDS.py
├── requirements.txt
└── README.md

---

## Requirements

- Python 3.8 or higher
- Linux-based system
- Root privileges (required for packet capture and IPS mode)

Install dependencies using:

	pip install -r requirements.txt

---

## Usage

Run the IDS with root privileges:

	sudo python IDS.py


Default configuration:
- Interface: lo
- IPS mode: disabled
- Training duration: 60 seconds

Configuration can be modified in the entry point:

	ids = RealIDS(iface="eth0", ips=True)
	ids.start()


---

## Alerts

The system generates real-time alerts for the following conditions:

| Alert Type | Description |
|-----------|-------------|
| SYN_FLOOD | Excessive SYN packets indicating a possible denial-of-service attack |
| PORT_SCAN | Rapid scanning of multiple destination ports |
| ANOMALY | Traffic pattern detected as anomalous by the machine learning model |

Alerts include confidence scores and are rate-limited using a decay mechanism.

---

## IPS Mode

When IPS mode is enabled, repeated malicious activity from the same source IP results in firewall rules being applied:

	iptables -A INPUT -s <ip> -j DROP


This mode should be used with caution, especially on production systems.

---

## Design Notes

- Traffic analysis is performed using flow-level statistics rather than payload inspection.
- Detection focuses on behavioral patterns derived from packet rates, byte rates, flag ratios, and port usage.
- Encrypted traffic (e.g., HTTPS) is analyzed using statistical and temporal characteristics only.
- The system is intended for educational, experimental, and prototyping purposes.

---

## Limitations

- Detection accuracy depends on the quality of the initial baseline training period.
- The system is not designed for high-throughput or carrier-grade network environments.
- No evaluation is performed against labeled datasets or ground-truth attack traces.
- Application identification is primarily port-based and may be inaccurate in some cases.

---

## Future Improvements

- More robust application classification beyond static port mapping.
- Enhanced baseline management and concept drift handling.
- PCAP replay support for offline testing and evaluation.
- Structured logging and export to external monitoring or SIEM systems.
- Improved performance metrics and observability (e.g., packet loss, flow rates).





















