"""
End-to-End AI Security System (5-Layer SOC Pipeline) — Tugas 4 (PJ065 Cyber Security)
======================================================================================
Prototipe Sistem Deteksi & Pencegahan Intrusi Berbasis AI secara End-to-End:
  Layer 1: Data Collection      -> Generator telemetri jaringan (Baseline Benign, Port Scan, Brute Force, Slow-Rate Evasion)
  Layer 2: Ingestion & Prep     -> Normalisasi fitur & pipeline streaming JSON
  Layer 3: AI Inference Engine  -> RandomForestClassifier (Scikit-Learn) + Explainable AI (Feature Importance / Kontributor Utama)
  Layer 4: SIEM & Correlation   -> Skema Alert JSON standar + Pemetaan MITRE ATT&CK + Logging terpusat
  Layer 5: Automated SOAR       -> Graduated Response (LOG / ESCALATE_HITL / BLOCK_IP) + Whitelisting + Simulasi Firewall

Cara Menjalankan:
  1. pip install fastapi uvicorn scikit-learn numpy pydantic
  2. uvicorn ai_soc_pipeline:app --host 127.0.0.1 --port 8001
  3. Buka http://localhost:8001/docs di browser untuk pengujian interaktif (Swagger UI)
"""

import time
import random
from datetime import datetime, timezone
from typing import Dict, List, Optional
import numpy as np
from fastapi import FastAPI, HTTPException
from pydantic import BaseModel, Field
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import precision_score, recall_score, f1_score, confusion_matrix

app = FastAPI(
    title="AI-SOC End-to-End Security Pipeline (Tugas 4 - PJ065)",
    description="Prototipe 5-Lapisan: Data Collection -> Ingestion -> AI/XAI -> SIEM (MITRE ATT&CK) -> SOAR (Graduated Response)",
    version="1.0.0"
)

# ==============================================================================
# KONFIGURASI KEAMANAN (WHITELIST, HUMAN-IN-THE-LOOP, & PENYIMPANAN IN-MEMORY)
# ==============================================================================
WHITELIST_IPS = {"127.0.0.1", "10.0.0.1", "192.168.1.1"}
BLOCKED_IPS: Dict[str, dict] = {}
SIEM_ALERTS: List[dict] = []
HITL_QUEUE: List[dict] = []

FEATURE_NAMES = [
    "req_per_sec",
    "failed_auth_count",
    "unique_ports_scanned",
    "avg_packet_size",
    "payload_entropy"
]

MITRE_MAP = {
    "BENIGN": {"tactic": "None", "technique_id": "N/A", "technique_name": "Normal Traffic"},
    "PORT_SCAN": {"tactic": "Discovery", "technique_id": "T1046", "technique_name": "Network Service Discovery"},
    "BRUTE_FORCE": {"tactic": "Credential Access", "technique_id": "T1110", "technique_name": "Brute Force"},
    "EVASION_SLOW_RATE": {"tactic": "Defense Evasion", "technique_id": "T1078 / T1110.001", "technique_name": "Slow-Rate Low-Noise Credential/Scan Probe"}
}

# ==============================================================================
# LAYER 3: INISIALISASI & PELATIHAN MODEL AI (RANDOM FOREST) + XAI
# ==============================================================================
def _generate_synthetic_sample(label: str):
    if label == "BENIGN":
        return [
            random.uniform(0.5, 12.0),     # req_per_sec
            random.randint(0, 1),          # failed_auth_count
            random.randint(1, 3),          # unique_ports_scanned
            random.uniform(350.0, 950.0),  # avg_packet_size
            random.uniform(2.5, 4.8),      # payload_entropy
        ]
    elif label == "PORT_SCAN":
        return [
            random.uniform(25.0, 120.0),
            random.randint(0, 2),
            random.randint(15, 100),
            random.uniform(40.0, 120.0),
            random.uniform(1.0, 3.0),
        ]
    elif label == "BRUTE_FORCE":
        return [
            random.uniform(15.0, 80.0),
            random.randint(8, 50),
            random.randint(1, 2),
            random.uniform(180.0, 420.0),
            random.uniform(4.5, 6.8),
        ]
    else:  # EVASION_SLOW_RATE
        return [
            random.uniform(2.0, 9.0),
            random.randint(3, 7),
            random.randint(4, 12),
            random.uniform(120.0, 300.0),
            random.uniform(4.2, 6.0),
        ]

def _train_model():
    X, y = [], []
    classes = ["BENIGN", "PORT_SCAN", "BRUTE_FORCE", "EVASION_SLOW_RATE"]
    random.seed(42)
    for cls in classes:
        for _ in range(150):
            X.append(_generate_synthetic_sample(cls))
            y.append(cls)
    model = RandomForestClassifier(n_estimators=100, max_depth=8, random_state=42)
    model.fit(np.array(X), np.array(y))
    return model

AI_MODEL = _train_model()

# ==============================================================================
# SKEMA DATA (LAYER 2: INGESTION & PREPROCESSING)
# ==============================================================================
class TelemetryEvent(BaseModel):
    src_ip: str = Field(..., example="192.168.10.55")
    dst_ip: str = Field(default="10.0.0.10")
    req_per_sec: float = Field(..., example=45.2)
    failed_auth_count: int = Field(..., example=18)
    unique_ports_scanned: int = Field(..., example=1)
    avg_packet_size: float = Field(..., example=280.5)
    payload_entropy: float = Field(..., example=5.7)

def anonymize_ip(ip: str) -> str:
    """Anonimisasi IP sesuai kepatuhan privasi UU PDP No. 27/2022."""
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.xxx.xxx"
    return "anonymized"

# ==============================================================================
# LAYER 5: SOAR PLAYBOOK (GRADUATED RESPONSE + WHITELISTING + HITL)
# ==============================================================================
def execute_soar_playbook(src_ip: str, threat_score: float, prediction: str, alert_id: str) -> dict:
    if src_ip in WHITELIST_IPS:
        return {
            "action": "WHITELISTED_BYPASS",
            "reason": f"IP {src_ip} berada dalam daftar putih (whitelist). Tidak dilakukan pemblokiran.",
            "hitl_required": False
        }
    if prediction == "BENIGN" or threat_score < 0.45:
        return {
            "action": "LOG_ONLY",
            "reason": "Threat score rendah (< 0.45). Aktivitas dicatat pada log SIEM.",
            "hitl_required": False
        }
    elif 0.45 <= threat_score < 0.78:
        ticket = {
            "alert_id": alert_id,
            "src_ip_masked": anonymize_ip(src_ip),
            "prediction": prediction,
            "threat_score": round(threat_score, 4),
            "status": "PENDING_ANALYST_REVIEW"
        }
        HITL_QUEUE.append(ticket)
        return {
            "action": "ESCALATE_HITL",
            "reason": "Threat score sedang (0.45 - 0.77). Eskalasi ke analis SOC (Human-in-the-Loop) untuk validasi manual.",
            "hitl_required": True
        }
    else:
        BLOCKED_IPS[src_ip] = {
            "blocked_at": datetime.now(timezone.utc).isoformat(),
            "alert_id": alert_id,
            "reason": prediction,
            "threat_score": round(threat_score, 4)
        }
        return {
            "action": "BLOCK_IP_FIREWALL",
            "reason": f"Threat score tinggi (>= 0.78). Playbook otomatis memblokir {anonymize_ip(src_ip)} pada firewall lokal.",
            "hitl_required": False
        }

# ==============================================================================
# ENDPOINTS API
# ==============================================================================
@app.get("/")
def root():
    return {
        "system": "AI-SOC End-to-End Security Pipeline (Tugas 4 - PJ065)",
        "layers": ["1. Collection", "2. Ingestion", "3. AI/XAI Inference", "4. SIEM/MITRE", "5. SOAR"],
        "docs": "/docs"
    }

@app.post("/api/v1/pipeline/analyze")
def analyze_event(event: TelemetryEvent):
    """Menjalankan seluruh pipeline 5-lapisan untuk satu event telemetri jaringan."""
    t_start_detect = time.perf_counter()

    # Layer 2: Feature extraction
    features = np.array([[
        event.req_per_sec,
        event.failed_auth_count,
        event.unique_ports_scanned,
        event.avg_packet_size,
        event.payload_entropy
    ]])

    # Layer 3: AI Inference & XAI Feature Importance
    probs = AI_MODEL.predict_proba(features)[0]
    classes = list(AI_MODEL.classes_)
    pred_idx = int(np.argmax(probs))
    prediction = classes[pred_idx]
    benign_prob = probs[classes.index("BENIGN")]
    threat_score = float(1.0 - benign_prob)

    importances = AI_MODEL.feature_importances_
    xai_explanation = sorted(
        [{"feature": FEATURE_NAMES[i], "value": float(features[0][i]), "importance": round(float(importances[i]), 4)}
         for i in range(len(FEATURE_NAMES))],
        key=lambda x: x["importance"],
        reverse=True
    )[:3]

    mttd_ms = (time.perf_counter() - t_start_detect) * 1000.0

    # Layer 4: SIEM Alert JSON & MITRE ATT&CK Mapping
    alert_id = f"ALT-{int(time.time() * 1000)}-{random.randint(100,999)}"
    mitre_info = MITRE_MAP.get(prediction, MITRE_MAP["BENIGN"])

    # Layer 5: Automated SOAR Response
    t_start_resp = time.perf_counter()
    soar_result = execute_soar_playbook(event.src_ip, threat_score, prediction, alert_id)
    mttr_ms = (time.perf_counter() - t_start_resp) * 1000.0

    alert_record = {
        "alert_id": alert_id,
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip_masked": anonymize_ip(event.src_ip),
        "dst_ip": event.dst_ip,
        "prediction": prediction,
        "threat_score": round(threat_score, 4),
        "mitre_attack": mitre_info,
        "xai_top_features": xai_explanation,
        "soar_action": soar_result,
        "latency_metrics_ms": {
            "mttd_ms": round(mttd_ms, 3),
            "mttr_ms": round(mttr_ms, 3)
        }
    }
    SIEM_ALERTS.append(alert_record)
    return alert_record

@app.post("/api/v1/evaluate/red-team")
def run_red_team_evaluation(samples_per_class: int = 25):
    """
    Menjalankan simulasi pengujian lengkap:
      - Baseline Benign
      - Port Scanning (T1046)
      - Brute Force (T1110)
      - Slow-Rate Evasion
    Menghasilkan metrik Precision, Recall, F1-Score, FPR, MTTD, dan MTTR.
    """
    random.seed(123)
    y_true, y_pred = [], []
    mttd_list, mttr_list = [], []
    classes = ["BENIGN", "PORT_SCAN", "BRUTE_FORCE", "EVASION_SLOW_RATE"]

    for cls in classes:
        for i in range(samples_per_class):
            s = _generate_synthetic_sample(cls)
            ev = TelemetryEvent(
                src_ip=f"172.20.1.{random.randint(10, 250)}",
                req_per_sec=s[0],
                failed_auth_count=s[1],
                unique_ports_scanned=s[2],
                avg_packet_size=s[3],
                payload_entropy=s[4]
            )
            res = analyze_event(ev)
            y_true.append(0 if cls == "BENIGN" else 1)
            y_pred.append(0 if res["prediction"] == "BENIGN" else 1)
            mttd_list.append(res["latency_metrics_ms"]["mttd_ms"])
            mttr_list.append(res["latency_metrics_ms"]["mttr_ms"])

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "total_events_tested": len(y_true),
        "classification_metrics": {
            "precision": round(float(precision_score(y_true, y_pred)), 4),
            "recall": round(float(recall_score(y_true, y_pred)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred)), 4),
            "false_positive_rate": round(float(fpr), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)}
        },
        "operational_metrics": {
            "avg_mttd_ms": round(float(np.mean(mttd_list)), 3),
            "avg_mttr_ms": round(float(np.mean(mttr_list)), 3)
        },
        "soar_summary": {
            "total_alerts_logged": len(SIEM_ALERTS),
            "total_blocked_ips": len(BLOCKED_IPS),
            "hitl_pending_reviews": len(HITL_QUEUE)
        }
    }

@app.get("/api/v1/siem/alerts")
def get_siem_alerts(limit: int = 20):
    """Melihat log peringatan terbaru pada SIEM (IP sudah dianonimisasi sesuai UU PDP)."""
    return {"count": len(SIEM_ALERTS), "alerts": SIEM_ALERTS[-limit:]}

@app.get("/api/v1/soar/status")
def get_soar_status():
    """Melihat daftar IP yang diblokir dan antrean Human-in-the-Loop (HITL)."""
    return {
        "whitelisted_ips": list(WHITELIST_IPS),
        "blocked_ips": BLOCKED_IPS,
        "hitl_queue": HITL_QUEUE[-20:]
    }
