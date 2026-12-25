# AI-SOC End-to-End Security Pipeline (5-Layer AI-IDS/IPS) — v2.0.0
**Tugas 4 (Kelompok) — Cyber Security (PJ065) | S2 Informatika PJJ — Universitas Amikom Yogyakarta**

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green.svg)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-RandomForest-orange.svg)](https://scikit-learn.org/)
[![SQLite](https://img.shields.io/badge/Database-SQLite3-lightgrey.svg)](https://www.sqlite.org/)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red.svg)](https://attack.mitre.org/)
[![UU PDP Compliant](https://img.shields.io/badge/Privacy-UU%20PDP%2027%2F2022-brightgreen.svg)]()

---

## 📌 Deskripsi Proyek
Repositori ini berisi prototipe **Sistem Deteksi dan Pencegahan Intrusi Berbasis AI secara End-to-End (*5-Layer AI-SOC Pipeline v2.0.0*)** yang dirancang untuk mengatasi masalah *alert fatigue* pada operasional *Security Operations Center* (SOC) modern. Sistem ini mampu menangkap telemetri jaringan, melakukan penyaringan awal (*Early-Drop Blocklist Guard*) dan anonimisasi IP, menjalankan inferensi *Machine Learning* dengan **Explainable AI (XAI)** lokal maupun global, mengorelasikan peringatan ke kerangka kerja **MITRE ATT&CK** dalam jendela geser 60 detik, serta mengeksekusi mitigasi otomatis (**SOAR**) dengan *Graduated Response*, *whitelisting*, *Human-in-the-Loop* (HITL), dan *rollback* pembukaan blokir IP.

### 👥 Anggota Kelompok
- **Kelompok [X]**
  1. Jois Taludio — 25.55.1821
  2. [Nama Anggota 2] — [NIM]
  3. [Nama Anggota 3] — [NIM]

### 🔗 Tautan Artefak Terkait
- **Video Demonstrasi (Unlisted, 7–10 menit):** `[Masukkan tautan YouTube/Google Drive di sini]`
- **Artikel Paper Ilmiah (IEEE 2-Kolom PDF):** `[Tugas Paper_IEEE_AI_SOC_Pipeline_Finall.pdf]`

---

## 🏗️ Arsitektur 5 Lapisan (v2.0.0)

```text
[ Layer 1: Data Collection ]
  Generator telemetri jaringan (Benign, Port Scan, Brute Force, Slow-Rate Evasion) + input manual API
             │
             ▼
[ Layer 2: Ingestion & Preprocessing ]
  Validasi Pydantic, ekstraksi 5 fitur, anonimisasi IP (UU PDP No. 27/2022), & Early-Drop Blocklist Guard
             │
             ▼
[ Layer 3: AI Inference Engine (FastAPI + Scikit-Learn) ]
  RandomForestClassifier (100 pohon, max_depth=8) → Threat Score + XAI (Global & Local Z-Score Deviation)
             │
             ▼
[ Layer 4: SIEM & Correlation ]
  SQLite persisten (ai_soc_pipeline.db), MITRE ATT&CK v16, & Korelasi Insiden lintas-event (60 detik)
             │
             ▼
[ Layer 5: Automated Response (SOAR) ]
  Graduated Response (LOG_ONLY | ESCALATE_HITL | BLOCK_IP_FIREWALL), Whitelist, HITL Resolve, & Rollback/Unblock
```

---

## 📁 Struktur Repositori
```text
ai-soc-pipeline-tugas4/
├── ai_soc_pipeline_final.py    # Kode utama prototipe 5-lapisan v2.0.0 (FastAPI + ML/XAI + SIEM + SOAR)
├── ai_soc_pipeline.db          # Basis data SQLite persisten (otomatis dibuat saat server dijalankan)
├── README.md                   # Dokumentasi reproduktifitas proyek
└── docs/                       # Tangkapan layar bukti pengujian & diagram arsitektur
```

---

## 🚀 Panduan Instalasi & Reproduktifitas

### 1. Prasyarat
- Python **3.10+**
- `pip` (Python package manager)

### 2. Instalasi Dependensi
Clone repositori ini atau simpan file `ai_soc_pipeline_final.py` di folder kerja Anda, lalu buka terminal/PowerShell dan jalankan:

```bash
pip install fastapi uvicorn scikit-learn numpy pydantic
```

### 3. Menjalankan Server Lokal
Jalankan server menggunakan Uvicorn pada port `8001` (terisolasi di *localhost*):

```bash
uvicorn ai_soc_pipeline_final:app --host 127.0.0.1 --port 8001
```

Setelah muncul pesan `Uvicorn running on http://127.0.0.1:8001`, buka browser dan akses antarmuka pengujian interaktif (**Swagger UI**) di:
```text
http://localhost:8001/docs
```

---

## 🧪 Daftar Endpoint & Skenario Pengujian

| Method | Endpoint | Fungsi Utama |
| :--- | :--- | :--- |
| `GET` | `/` | Informasi status sistem dan daftar 5 lapisan pipeline. |
| `POST` | `/api/v1/pipeline/analyze` | Menganalisis 1 event telemetri jaringan secara *end-to-end* (Early-Drop, XAI, MITRE, SOAR). |
| `POST` | `/api/v1/evaluate/red-team` | Menjalankan simulasi 4 kelas trafik (*Benign*, *Port Scan*, *Brute Force*, *Slow-Rate Evasion*) dan menghitung metrik evaluasi otomatis. |
| `GET` | `/api/v1/siem/alerts` | Menampilkan log peringatan JSON terbaru di SIEM (dengan IP termasking). |
| `GET` | `/api/v1/siem/incidents` | Menampilkan daftar insiden hasil korelasi lintas-event dalam jendela geser 60 detik. |
| `GET` | `/api/v1/soar/status` | Menampilkan `whitelisted_ips`, `blocked_ips`, jumlah `dropped_events`, riwayat *rollback*, dan antrean *HITL*. |
| `POST` | `/api/v1/soar/hitl/resolve` | Aksi analis SOC Tier-2 untuk memutuskan `BLOCK` atau `DISMISS` pada tiket antrean HITL. |
| `POST` | `/api/v1/soar/unblock` | Mekanisme *rollback* untuk membuka blokir IP apabila terbukti *false positive*. |

### Contoh Perintah Uji Cepat (`curl`)
```bash
curl -X POST "http://localhost:8001/api/v1/evaluate/red-team?samples_per_class=25" -H "accept: application/json" -d ""
```

---

## 📊 Hasil Pengujian Empiris v2.0.0 (Red Teaming & Evaluasi)

Pengujian dijalankan melalui Swagger UI menggunakan `samples_per_class=25` (total **100 event**: 25 *Benign*, 25 *Port Scan*, 25 *Brute Force*, 25 *Slow-Rate Evasion*):

### 1. Metrik Klasifikasi & Operasional
| Metrik | Nilai Aktual v2.0.0 | Keterangan |
| :--- | :---: | :--- |
| **Total event dikirimkan** | `100 event` | 25 event per kelas |
| **Early-Drop di Layer 2** | `38 event (38%)` | Serangan berulang langsung dihentikan sebelum masuk AI |
| **Event dievaluasi mesin AI** | `62 event (62%)` | 25 Benign dan 37 Serangan unik |
| **Precision / Recall / F1-Score** | `1.00 / 1.00 / 1.00` | Pada 62 event yang dievaluasi model |
| **False Positive Rate (FPR)** | `0.00` (0%) | `TN = 25`, `FP = 0` |
| **Confusion Matrix** | `TN: 25, FP: 0, FN: 0, TP: 37` | 62/62 event terklasifikasi benar |
| **Avg MTTD** (*Mean Time to Detect*) | `83.723 ms` | Inferensi AI + XAI lokal per-event |
| **Avg MTTR** (*Mean Time to Respond*) | `10.234 ms` | Eksekusi playbook SOAR + penulisan SQLite |
| **Insiden Terkorelasi (60s)** | `1 insiden (CRITICAL)` | `INC-1798163325252-144` (37 alert, 3 teknik MITRE) |
| **IP Unik Diblokir** | `37 IP` | 20 `PORT_SCAN`, 13 `BRUTE_FORCE`, 4 `EVASION_SLOW_RATE` |

### 2. Contoh Respons Early-Drop & Rollback
- **Early-Drop (`DROPPED_BY_BLOCKLIST`):** Event dari IP yang sudah diblokir langsung dihentikan di Layer 2 dengan referensi ID alert sebelumnya (mis. `ALT-1798163325252-507`).
- **Rollback (`POST /api/v1/soar/unblock`):** IP `172.20.1.26` berhasil dibuka blokirnya oleh `SOC-Analyst-01` dengan status `"action": "ROLLBACK_UNBLOCK_IP"` dan tercatat di `ROLLBACK_LOG`.


## ⚖️ Tata Kelola, Etika & Keterbatasan Sistem
- **Kepatuhan Privasi (UU PDP No. 27/2022):** Seluruh alamat IP sumber disamarkan otomatis dua oktet terakhir (`anonymize_ip()`) pada log SIEM, insiden terkorelasi, antrean HITL, dan respons *rollback*.
- **Keterbatasan (*System Limitations*):** Metrik sempurna (`F1 = 1.0`, `FPR = 0`) diperoleh pada data sintetis bersih. Pada uji gangguan (*noise* 0,5 simpangan baku), FPR meningkat menjadi `0.345` dengan `EVASION_SLOW_RATE` sebagai kelas tersulit. Selain itu, Early-Drop saat ini berjalan di lapisan aplikasi FastAPI (belum terhubung ke `iptables`/`nftables`), serta belum dilengkapi autentikasi RBAC/JWT.
- **Pengembangan Lanjutan:** Validasi menggunakan dataset jaringan riil (`CICIDS2017` revisi / `UNSW-NB15`), integrasi SHAP/LIME, autentikasi RBAC, serta koneksi ke firewall OS dan platform SIEM eksternal (Wazuh/Elastic Security).

---

## 📚 Lisensi
Proyek ini dibuat semata-mata untuk keperluan akademik pada mata kuliah **PJ065 — Cyber Security (S2 Informatika PJJ)**.
