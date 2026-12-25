"""
End-to-End AI Security System (5-Layer SOC Pipeline) — Tugas 4 (PJ065 Cyber Security)
======================================================================================
Versi Lengkap & Terintegrasi (v2.0.0) sesuai Spesifikasi Teknis & Rubrik "Sangat Baik":

  Layer 1: Data Collection      -> Generator telemetri jaringan sintetis (Benign, Port Scan,
                                   Brute Force, Slow-Rate Evasion) + dukungan input manual/stream
  Layer 2: Ingestion & Prep     -> Validasi Pydantic, ekstraksi fitur, anonimisasi IP (UU PDP
                                   No. 27/2022), & Early-Drop Blocklist Guard
  Layer 3: AI Inference Engine  -> RandomForestClassifier (Scikit-Learn) + Explainable AI (XAI)
                                   lokal per-event (deviasi fitur terhadap baseline benign) & global
  Layer 4: SIEM & Correlation   -> Alert JSON terstandar, pemetaan MITRE ATT&CK v16, penyimpanan
                                   persisten SQLite, & Sliding-Window Multi-Event Correlation (60s)
  Layer 5: Automated SOAR       -> Graduated Response (LOG_ONLY / ESCALATE_HITL / BLOCK_IP_FIREWALL),
                                   Whitelisting, HITL Resolve Endpoint, & Rollback/Unblock IP

Cara Menjalankan:
  1. pip install fastapi uvicorn scikit-learn numpy pydantic
  2. uvicorn ai_soc_pipeline_final:app --host 127.0.0.1 --port 8001
  3. Buka http://localhost:8001/docs di browser untuk pengujian interaktif (Swagger UI)
"""

import json
import random
import sqlite3
import time
from datetime import datetime, timezone
from typing import Dict, List, Optional

import numpy as np
from fastapi import FastAPI, HTTPException, Query
from pydantic import BaseModel, Field
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

# ==============================================================================
# INISIALISASI APLIKASI & KONFIGURASI KEAMANAN
# ==============================================================================
app = FastAPI(
    title="AI-SOC End-to-End Security Pipeline — Final (Tugas 4 - PJ065)",
    description=(
        "Prototipe 5-Lapisan lengkap: Collection -> Ingestion (UU PDP + Early-Drop) -> "
        "AI/XAI (Lokal & Global) -> SIEM (SQLite + MITRE ATT&CK + Korelasi 60s) -> "
        "SOAR (Graduated Response + Whitelist + HITL Resolve + Rollback/Unblock)"
    ),
    version="2.0.0",
)

DB_PATH = "ai_soc_pipeline.db"
WHITELIST_IPS = {"127.0.0.1", "10.0.0.1", "192.168.1.1"}
CORRELATION_WINDOW_SEC = 60  # Jendela waktu korelasi lintas-event (detik)

# Penyimpanan in-memory cepat (O(1)) yang disinkronkan ke SQLite
BLOCKED_IPS: Dict[str, dict] = {}
SIEM_ALERTS: List[dict] = []
SIEM_INCIDENTS: Dict[str, dict] = {}
DROPPED_EVENTS_LOG: List[dict] = []
HITL_QUEUE: List[dict] = []
ROLLBACK_LOG: List[dict] = []

FEATURE_NAMES = [
    "req_per_sec",
    "failed_auth_count",
    "unique_ports_scanned",
    "avg_packet_size",
    "payload_entropy",
]

MITRE_MAP = {
    "BENIGN": {"tactic": "None", "technique_id": "N/A", "technique_name": "Normal Traffic"},
    "PORT_SCAN": {"tactic": "Discovery", "technique_id": "T1046", "technique_name": "Network Service Discovery"},
    "BRUTE_FORCE": {"tactic": "Credential Access", "technique_id": "T1110", "technique_name": "Brute Force"},
    "EVASION_SLOW_RATE": {
        "tactic": "Defense Evasion",
        "technique_id": "T1078 / T1110.001",
        "technique_name": "Slow-Rate Low-Noise Credential/Scan Probe",
    },
}


# ==============================================================================
# PENYIMPANAN PERSISTEN (SQLITE)
# ==============================================================================
def init_db() -> None:
    conn = sqlite3.connect(DB_PATH)
    cur = conn.cursor()
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id TEXT PRIMARY KEY,
            timestamp TEXT,
            src_ip_masked TEXT,
            prediction TEXT,
            threat_score REAL,
            mitre_technique TEXT,
            soar_action TEXT,
            payload_json TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS incidents (
            incident_id TEXT PRIMARY KEY,
            src_ip_masked TEXT,
            first_seen TEXT,
            last_seen TEXT,
            event_count INTEGER,
            mitre_techniques TEXT,
            severity TEXT
        )
        """
    )
    cur.execute(
        """
        CREATE TABLE IF NOT EXISTS blocked_ips (
            src_ip TEXT PRIMARY KEY,
            blocked_at TEXT,
            alert_id TEXT,
            reason TEXT,
            threat_score REAL
        )
        """
    )
    conn.commit()
    # Pulihkan daftar IP terblokir dari database jika server pernah restart
    cur.execute("SELECT src_ip, blocked_at, alert_id, reason, threat_score FROM blocked_ips")
    for row in cur.fetchall():
        BLOCKED_IPS[row[0]] = {
            "blocked_at": row[1],
            "alert_id": row[2],
            "reason": row[3],
            "threat_score": row[4],
        }
    conn.close()


def persist_alert(alert: dict) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT OR REPLACE INTO alerts VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
        (
            alert["alert_id"],
            alert["timestamp"],
            alert["src_ip_masked"],
            alert["prediction"],
            alert["threat_score"],
            alert["mitre_attack"]["technique_id"],
            alert["soar_action"]["action"],
            json.dumps(alert),
        ),
    )
    conn.commit()
    conn.close()


def persist_incident(inc: dict) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT OR REPLACE INTO incidents VALUES (?, ?, ?, ?, ?, ?, ?)",
        (
            inc["incident_id"],
            inc["src_ip_masked"],
            inc["first_seen"],
            inc["last_seen"],
            inc["event_count"],
            json.dumps(inc["mitre_techniques"]),
            inc["severity"],
        ),
    )
    conn.commit()
    conn.close()


def persist_blocked_ip(src_ip: str, info: dict) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute(
        "INSERT OR REPLACE INTO blocked_ips VALUES (?, ?, ?, ?, ?)",
        (src_ip, info["blocked_at"], info["alert_id"], info["reason"], info["threat_score"]),
    )
    conn.commit()
    conn.close()


def delete_blocked_ip_db(src_ip: str) -> None:
    conn = sqlite3.connect(DB_PATH)
    conn.execute("DELETE FROM blocked_ips WHERE src_ip = ?", (src_ip,))
    conn.commit()
    conn.close()


init_db()


# ==============================================================================
# LAYER 1 & 3: GENERATOR TELEMETRI & PELATIHAN MODEL AI + XAI LOKAL/GLOBAL
# ==============================================================================
def _generate_synthetic_sample(label: str) -> list:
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
    X_arr = np.array(X)
    y_arr = np.array(y)

    # Baseline statistik dari kelas BENIGN untuk XAI lokal (z-score deviation per event)
    benign_mask = y_arr == "BENIGN"
    benign_mean = np.mean(X_arr[benign_mask], axis=0)
    benign_std = np.std(X_arr[benign_mask], axis=0) + 1e-6

    model = RandomForestClassifier(n_estimators=100, max_depth=8, random_state=42)
    model.fit(X_arr, y_arr)
    return model, benign_mean, benign_std


AI_MODEL, BENIGN_MEAN, BENIGN_STD = _train_model()


# ==============================================================================
# SKEMA PYDANTIC (LAYER 2 & LAYER 5)
# ==============================================================================
class TelemetryEvent(BaseModel):
    src_ip: str = Field(..., example="192.168.10.55")
    dst_ip: str = Field(default="10.0.0.10")
    req_per_sec: float = Field(..., ge=0, example=45.2)
    failed_auth_count: int = Field(..., ge=0, example=18)
    unique_ports_scanned: int = Field(..., ge=1, example=1)
    avg_packet_size: float = Field(..., ge=0, example=280.5)
    payload_entropy: float = Field(..., ge=0, example=5.7)


class UnblockRequest(BaseModel):
    src_ip: str = Field(..., example="192.168.10.55")
    analyst_name: str = Field(..., example="SOC-Analyst-01")
    reason: str = Field(default="False positive confirmed after review")


class HitlResolveRequest(BaseModel):
    alert_id: str = Field(..., example="ALT-1798118153005-829")
    decision: str = Field(..., example="BLOCK", description="Pilih: BLOCK atau DISMISS")
    analyst_name: str = Field(..., example="SOC-Analyst-01")
    notes: str = Field(default="Reviewed by Tier-2 analyst")


def anonymize_ip(ip: str) -> str:
    """Anonimisasi 2 oktet terakhir IP sesuai prinsip minimasi data UU PDP No. 27/2022."""
    parts = ip.split(".")
    if len(parts) == 4:
        return f"{parts[0]}.{parts[1]}.xxx.xxx"
    return "anonymized"


# ==============================================================================
# LAYER 4: KORELASI INSIDEN LINTAS-EVENT (SLIDING WINDOW 60 DETIK)
# ==============================================================================
def correlate_to_incident(alert: dict, now_ts: float) -> dict:
    ip_masked = alert["src_ip_masked"]
    tech_id = alert["mitre_attack"]["technique_id"]
    existing = SIEM_INCIDENTS.get(ip_masked)

    if existing and (now_ts - existing["_last_seen_ts"]) <= CORRELATION_WINDOW_SEC:
        existing["event_count"] += 1
        existing["last_seen"] = alert["timestamp"]
        existing["_last_seen_ts"] = now_ts
        if tech_id not in existing["mitre_techniques"] and tech_id != "N/A":
            existing["mitre_techniques"].append(tech_id)
        existing["alert_ids"].append(alert["alert_id"])
        existing["severity"] = (
            "CRITICAL"
            if len(existing["mitre_techniques"]) >= 2 or existing["event_count"] >= 3
            else "HIGH"
        )
    else:
        inc_id = f"INC-{int(now_ts * 1000)}-{random.randint(100, 999)}"
        existing = {
            "incident_id": inc_id,
            "src_ip_masked": ip_masked,
            "first_seen": alert["timestamp"],
            "last_seen": alert["timestamp"],
            "_last_seen_ts": now_ts,
            "event_count": 1,
            "mitre_techniques": [tech_id] if tech_id != "N/A" else [],
            "alert_ids": [alert["alert_id"]],
            "severity": "MEDIUM",
        }
        SIEM_INCIDENTS[ip_masked] = existing

    persist_incident(existing)
    return {
        "incident_id": existing["incident_id"],
        "event_count": existing["event_count"],
        "correlated_techniques": existing["mitre_techniques"],
        "severity": existing["severity"],
    }


# ==============================================================================
# LAYER 5: SOAR PLAYBOOK (GRADUATED RESPONSE + WHITELISTING + HITL)
# ==============================================================================
def execute_soar_playbook(src_ip: str, threat_score: float, prediction: str, alert_id: str) -> dict:
    if src_ip in WHITELIST_IPS:
        return {
            "action": "WHITELISTED_BYPASS",
            "reason": f"IP {src_ip} berada dalam daftar putih (whitelist). Tidak dilakukan pemblokiran.",
            "hitl_required": False,
        }
    if prediction == "BENIGN" or threat_score < 0.45:
        return {
            "action": "LOG_ONLY",
            "reason": "Threat score rendah (< 0.45). Aktivitas dicatat pada log SIEM.",
            "hitl_required": False,
        }
    elif 0.45 <= threat_score < 0.78:
        ticket = {
            "alert_id": alert_id,
            "src_ip": src_ip,  # disimpan sementara untuk aksi resolve analis
            "src_ip_masked": anonymize_ip(src_ip),
            "prediction": prediction,
            "threat_score": round(threat_score, 4),
            "status": "PENDING_ANALYST_REVIEW",
        }
        HITL_QUEUE.append(ticket)
        return {
            "action": "ESCALATE_HITL",
            "reason": "Threat score sedang (0.45 - 0.77). Eskalasi ke analis SOC (Human-in-the-Loop).",
            "hitl_required": True,
        }
    else:
        block_info = {
            "blocked_at": datetime.now(timezone.utc).isoformat(),
            "alert_id": alert_id,
            "reason": prediction,
            "threat_score": round(threat_score, 4),
        }
        BLOCKED_IPS[src_ip] = block_info
        persist_blocked_ip(src_ip, block_info)
        return {
            "action": "BLOCK_IP_FIREWALL",
            "reason": f"Threat score tinggi (>= 0.78). Playbook otomatis memblokir {anonymize_ip(src_ip)}.",
            "hitl_required": False,
        }


# ==============================================================================
# ENDPOINTS API
# ==============================================================================
@app.get("/")
def root():
    return {
        "system": "AI-SOC End-to-End Security Pipeline v2.0.0 (Tugas 4 - PJ065)",
        "layers": [
            "1. Collection",
            "2. Ingestion (UU PDP + Early-Drop)",
            "3. AI/XAI Inference (Global & Local Deviation)",
            "4. SIEM (SQLite + MITRE ATT&CK + 60s Correlation)",
            "5. SOAR (Graduated Response + HITL Resolve + Rollback)",
        ],
        "docs": "/docs",
    }


@app.post("/api/v1/pipeline/analyze")
def analyze_event(event: TelemetryEvent):
    """Menjalankan seluruh pipeline 5-lapisan untuk satu event telemetri jaringan."""
    # Layer 2: Early-Drop Blocklist Guard
    if event.src_ip in BLOCKED_IPS:
        drop_record = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "src_ip_masked": anonymize_ip(event.src_ip),
            "action": "DROPPED_BY_BLOCKLIST",
            "reason": f"IP sudah diblokir berdasarkan {BLOCKED_IPS[event.src_ip]['alert_id']}",
        }
        DROPPED_EVENTS_LOG.append(drop_record)
        return drop_record

    t_start_detect = time.perf_counter()

    # Layer 2: Ekstraksi fitur
    x_vec = np.array([
        [
            event.req_per_sec,
            event.failed_auth_count,
            event.unique_ports_scanned,
            event.avg_packet_size,
            event.payload_entropy,
        ]
    ])

    # Layer 3: AI Inference + XAI Global & Lokal (Z-score deviasi terhadap baseline benign)
    probs = AI_MODEL.predict_proba(x_vec)[0]
    classes = list(AI_MODEL.classes_)
    pred_idx = int(np.argmax(probs))
    prediction = classes[pred_idx]
    benign_prob = probs[classes.index("BENIGN")]
    threat_score = float(1.0 - benign_prob)

    global_imp = AI_MODEL.feature_importances_
    z_scores = (x_vec[0] - BENIGN_MEAN) / BENIGN_STD
    xai_explanation = sorted(
        [
            {
                "feature": FEATURE_NAMES[i],
                "value": round(float(x_vec[0][i]), 3),
                "global_importance": round(float(global_imp[i]), 4),
                "local_z_deviation": round(float(z_scores[i]), 2),
                "local_score": round(float(abs(z_scores[i]) * global_imp[i]), 4),
            }
            for i in range(len(FEATURE_NAMES))
        ],
        key=lambda x: x["local_score"],
        reverse=True,
    )[:3]

    mttd_ms = (time.perf_counter() - t_start_detect) * 1000.0

    # Layer 4: Alert JSON & MITRE ATT&CK
    now_ts = time.time()
    alert_id = f"ALT-{int(now_ts * 1000)}-{random.randint(100, 999)}"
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
            "mttr_ms": round(mttr_ms, 3),
        },
    }

    # Layer 4: Korelasi lintas-event ke Incident (60s window)
    if prediction != "BENIGN":
        alert_record["incident_correlation"] = correlate_to_incident(alert_record, now_ts)

    SIEM_ALERTS.append(alert_record)
    persist_alert(alert_record)
    return alert_record


@app.post("/api/v1/evaluate/red-team")
def run_red_team_evaluation(samples_per_class: int = Query(25, ge=5, le=200)):
    """Simulasi pengujian 4 tahap: Benign, Port Scan, Brute Force, Slow-Rate Evasion."""
    random.seed(123)
    y_true, y_pred = [], []
    mttd_list, mttr_list = [], []
    dropped_count = 0
    classes = ["BENIGN", "PORT_SCAN", "BRUTE_FORCE", "EVASION_SLOW_RATE"]

    for cls in classes:
        for _ in range(samples_per_class):
            s = _generate_synthetic_sample(cls)
            ev = TelemetryEvent(
                src_ip=f"172.20.1.{random.randint(10, 60)}",
                req_per_sec=s[0],
                failed_auth_count=s[1],
                unique_ports_scanned=s[2],
                avg_packet_size=s[3],
                payload_entropy=s[4],
            )
            res = analyze_event(ev)
            if res.get("action") == "DROPPED_BY_BLOCKLIST":
                dropped_count += 1
                continue

            y_true.append(0 if cls == "BENIGN" else 1)
            y_pred.append(0 if res["prediction"] == "BENIGN" else 1)
            mttd_list.append(res["latency_metrics_ms"]["mttd_ms"])
            mttr_list.append(res["latency_metrics_ms"]["mttr_ms"])

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else 0.0

    return {
        "total_events_submitted": samples_per_class * len(classes),
        "dropped_at_ingestion_blocklist": dropped_count,
        "total_events_tested": len(y_true),
        "classification_metrics": {
            "precision": round(float(precision_score(y_true, y_pred, zero_division=0)), 4),
            "recall": round(float(recall_score(y_true, y_pred, zero_division=0)), 4),
            "f1_score": round(float(f1_score(y_true, y_pred, zero_division=0)), 4),
            "false_positive_rate": round(float(fpr), 4),
            "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        },
        "operational_metrics": {
            "avg_mttd_ms": round(float(np.mean(mttd_list)), 3) if mttd_list else 0.0,
            "avg_mttr_ms": round(float(np.mean(mttr_list)), 3) if mttr_list else 0.0,
        },
        "soar_summary": {
            "total_alerts_logged": len(SIEM_ALERTS),
            "total_correlated_incidents": len(SIEM_INCIDENTS),
            "total_blocked_ips": len(BLOCKED_IPS),
            "dropped_events_total": len(DROPPED_EVENTS_LOG),
            "hitl_pending_reviews": sum(1 for t in HITL_QUEUE if t["status"] == "PENDING_ANALYST_REVIEW"),
        },
    }


@app.get("/api/v1/siem/alerts")
def get_siem_alerts(limit: int = Query(20, ge=1, le=200)):
    """Melihat log peringatan terbaru pada SIEM (IP sudah dianonimisasi sesuai UU PDP)."""
    return {"count": len(SIEM_ALERTS), "alerts": SIEM_ALERTS[-limit:]}


@app.get("/api/v1/siem/incidents")
def get_siem_incidents():
    """Melihat daftar insiden hasil korelasi lintas-event (jendela 60 detik)."""
    cleaned = [
        {k: v for k, v in inc.items() if not k.startswith("_")}
        for inc in SIEM_INCIDENTS.values()
    ]
    return {"count": len(cleaned), "incidents": cleaned}


@app.get("/api/v1/soar/status")
def get_soar_status():
    """Melihat whitelist, blocklist, log early-drop, riwayat rollback, dan antrean HITL."""
    sanitized_hitl = [
        {k: v for k, v in t.items() if k != "src_ip"} for t in HITL_QUEUE[-20:]
    ]
    return {
        "whitelisted_ips": sorted(list(WHITELIST_IPS)),
        "blocked_ips_count": len(BLOCKED_IPS),
        "blocked_ips": BLOCKED_IPS,
        "dropped_events_count": len(DROPPED_EVENTS_LOG),
        "rollback_history": ROLLBACK_LOG[-20:],
        "hitl_queue": sanitized_hitl,
    }


@app.post("/api/v1/soar/unblock")
def rollback_unblock_ip(req: UnblockRequest):
    """Mekanisme Rollback SOAR: Membuka blokir IP jika terbukti false positive."""
    if req.src_ip not in BLOCKED_IPS:
        raise HTTPException(status_code=404, detail=f"IP {req.src_ip} tidak ditemukan dalam daftar blokir.")
    removed = BLOCKED_IPS.pop(req.src_ip)
    delete_blocked_ip_db(req.src_ip)
    audit = {
        "timestamp": datetime.now(timezone.utc).isoformat(),
        "src_ip_masked": anonymize_ip(req.src_ip),
        "previous_alert_id": removed["alert_id"],
        "analyst_name": req.analyst_name,
        "reason": req.reason,
        "action": "ROLLBACK_UNBLOCK_IP",
    }
    ROLLBACK_LOG.append(audit)
    return audit


@app.post("/api/v1/soar/hitl/resolve")
def resolve_hitl_ticket(req: HitlResolveRequest):
    """Aksi Analis SOC (Human-in-the-Loop): Memutuskan BLOCK atau DISMISS pada antrean HITL."""
    decision = req.decision.upper()
    if decision not in {"BLOCK", "DISMISS"}:
        raise HTTPException(status_code=400, detail="decision harus 'BLOCK' atau 'DISMISS'.")

    ticket = next((t for t in HITL_QUEUE if t["alert_id"] == req.alert_id), None)
    if not ticket:
        raise HTTPException(status_code=404, detail=f"Tiket HITL untuk alert_id {req.alert_id} tidak ditemukan.")

    ticket["status"] = f"RESOLVED_{decision}"
    ticket["resolved_by"] = req.analyst_name
    ticket["resolved_at"] = datetime.now(timezone.utc).isoformat()
    ticket["notes"] = req.notes

    if decision == "BLOCK":
        src_ip = ticket["src_ip"]
        block_info = {
            "blocked_at": ticket["resolved_at"],
            "alert_id": req.alert_id,
            "reason": f"HITL_APPROVED_{ticket['prediction']}",
            "threat_score": ticket["threat_score"],
        }
        BLOCKED_IPS[src_ip] = block_info
        persist_blocked_ip(src_ip, block_info)

    return {k: v for k, v in ticket.items() if k != "src_ip"}
