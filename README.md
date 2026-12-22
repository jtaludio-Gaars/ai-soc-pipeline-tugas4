# AI-SOC End-to-End Security Pipeline (5-Layer AI-IDS/IPS)
**Tugas 4 (Kelompok) — Cyber Security (PJ065) | S2 Informatika PJJ — Universitas Amikom Yogyakarta**

[![Python](https://img.shields.io/badge/Python-3.10+-blue.svg)](https://www.python.org/)
[![FastAPI](https://img.shields.io/badge/FastAPI-0.100+-green.svg)](https://fastapi.tiangolo.com/)
[![Scikit-Learn](https://img.shields.io/badge/Scikit--Learn-RandomForest-orange.svg)](https://scikit-learn.org/)
[![MITRE ATT&CK](https://img.shields.io/badge/Framework-MITRE%20ATT%26CK-red.svg)](https://attack.mitre.org/)
[![UU PDP Compliant](https://img.shields.io/badge/Privacy-UU%20PDP%2027%2F2022-brightgreen.svg)]()

---

## 📌 Deskripsi Proyek
Repositori ini berisi prototipe **Sistem Deteksi dan Pencegahan Intrusi Berbasis AI secara End-to-End (*5-Layer AI-SOC Pipeline*)** yang dirancang untuk mengatasi masalah *alert fatigue* pada operasional *Security Operations Center* (SOC) modern. Sistem ini mampu menangkap telemetri jaringan, melakukan pra-pemrosesan fitur, menjalankan inferensi *Machine Learning* dengan **Explainable AI (XAI)**, mengorelasikan peringatan ke kerangka kerja **MITRE ATT&CK**, serta mengeksekusi tindakan mitigasi otomatis (**SOAR**) dengan mekanisme *Graduated Response*, *whitelisting*, dan *Human-in-the-Loop* (HITL).

### 👥 Anggota Kelompok
* **Kelompok [X]**
  1. [Jois Taludio 1] — [25.55.1821]
  2. [Nama Anggota 2] — [NIM]
  3. [Nama Anggota 3] — [NIM]
  4. [Nama Anggota 3] — [NIM]

### 🔗 Tautan Artefak Terkait
* **Video Demonstrasi (Unlisted, 7–10 menit):** `[Masukkan tautan YouTube/Google Drive di sini]`
* **Artikel Paper Ilmiah (IEEE 2-Kolom PDF):** `[Nama_File_Paper_IEEE_Tugas4.pdf]`

---

## 🏗️ Arsitektur 5 Lapisan (End-to-End Pipeline)

```text
[ Layer 1: Data Collection ]
  Generator telemetri jaringan (Benign, Port Scan, Brute Force, Slow-Rate Evasion)
             │
             ▼
[ Layer 2: Ingestion & Preprocessing ]
  Ekstraksi 5 fitur utama & anonimisasi IP otomatis (UU PDP No. 27/2022)
             │
             ▼
[ Layer 3: AI Inference Engine (FastAPI + Scikit-Learn) ]
  RandomForestClassifier → Threat Score + Top-3 Feature Importance (XAI)
             │
             ▼
[ Layer 4: SIEM & Correlation ]
  Penyimpanan JSON Alert terpusat + Pemetaan taktik/teknik MITRE ATT&CK
             │
             ▼
[ Layer 5: Automated Response (SOAR) ]
  Graduated Response: LOG_ONLY | ESCALATE_HITL | BLOCK_IP_FIREWALL (+ Whitelist)
```

---

## 📁 Struktur Repositori
```text
ai-soc-pipeline/
├── ai_soc_pipeline.py          # Kode utama prototipe 5-lapisan (FastAPI + ML/XAI + SIEM + SOAR)
├── requirements.txt            # Daftar dependensi Python (opsional)
├── README.md                   # Dokumentasi reproduktifitas proyek
└── docs/                       # Tangkapan layar bukti pengujian & diagram arsitektur
```

---

## 🚀 Panduan Instalasi & Reproduktifitas

### 1. Prasyarat
* Python **3.10+**
* `pip` (Python package manager)

### 2. Instalasi Dependensi
Clone repositori ini atau simpan file `ai_soc_pipeline.py` di folder kerja Anda (misalnya `Downloads`), lalu buka terminal/PowerShell dan jalankan:

```bash
pip install fastapi uvicorn scikit-learn numpy pydantic
```

### 3. Menjalankan Server Lokal
Jalankan server menggunakan Uvicorn pada port `8001` (terisolasi di *localhost*):

```bash
uvicorn ai_soc_pipeline:app --host 127.0.0.1 --port 8001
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
| `POST` | `/api/v1/pipeline/analyze` | Menganalisis 1 event telemetri jaringan secara *end-to-end* (XAI, MITRE, SOAR). |
| `POST` | `/api/v1/evaluate/red-team` | Menjalankan simulasi 4 kelas trafik (*Benign*, *Port Scan*, *Brute Force*, *Slow-Rate Evasion*) dan menghitung metrik evaluasi otomatis. |
| `GET` | `/api/v1/siem/alerts` | Menampilkan log peringatan JSON terbaru di SIEM (dengan IP termasking). |
| `GET` | `/api/v1/soar/status` | Menampilkan daftar `whitelisted_ips`, `blocked_ips`, dan antrean *Human-in-the-Loop* (`hitl_queue`). |

### Contoh Perintah Uji Cepat (`curl`)
```bash
curl -X POST "http://localhost:8001/api/v1/evaluate/red-team?samples_per_class=25" -H "accept: application/json" -d ""
```

---

## 📊 Hasil Pengujian Empiris (Red Teaming & Evaluasi)

Pengujian dilakukan menggunakan `samples_per_class=25` (total **100 event**: 25 *Benign*, 25 *Port Scan*, 25 *Brute Force*, 25 *Slow-Rate Evasion*):

### 1. Metrik Klasifikasi & Operasional
| Metrik | Nilai Aktual | Keterangan |
| :--- | :---: | :--- |
| **Precision** | `1.0` (100%) | Tidak ada *false alarm* (`FP = 0`) |
| **Recall** | `1.0` (100%) | Seluruh serangan terdeteksi (`FN = 0`) |
| **F1-Score** | `1.0` (100%) | Keseimbangan presisi dan recall pada dataset simulasi |
| **False Positive Rate (FPR)** | `0.0` (0%) | `TN = 25`, `FP = 0` |
| **Confusion Matrix** | `TN: 25, FP: 0, FN: 0, TP: 75` | 100/100 event terklasifikasi benar |
| **Avg MTTD** (*Mean Time to Detect*) | `7.731 ms` | Waktu rata-rata inferensi AI & XAI |
| **Avg MTTR** (*Mean Time to Respond*) | `0.008 ms` | Waktu rata-rata eksekusi playbook SOAR |

### 2. Contoh Output Pipeline (`POST /api/v1/pipeline/analyze`)
* **Input:** `src_ip: "192.168.10.55"`, `req_per_sec: 45.2`, `failed_auth_count: 18`
* **Anonimisasi UU PDP:** `src_ip_masked: "192.168.xxx.xxx"`
* **Prediksi & Threat Score:** `BRUTE_FORCE` (`1.0`)
* **Pemetaan MITRE ATT&CK:** `T1110` (*Credential Access — Brute Force*)
* **Explainable AI (Top 3 Features):**
  1. `failed_auth_count` (`value: 18`, `importance: 0.3075`)
  2. `unique_ports_scanned` (`value: 1`, `importance: 0.2527`)
  3. `avg_packet_size` (`value: 280.5`, `importance: 0.197`)
* **Tindakan SOAR:** `BLOCK_IP_FIREWALL` (`hitl_required: false`)

---

## ⚖️ Tata Kelola, Etika & Keterbatasan Sistem
* **Kepatuhan Privasi (UU PDP No. 27/2022):** Seluruh alamat IP sumber disamarkan secara otomatis (`anonymize_ip()`) sebelum disimpan ke log SIEM atau ditampilkan pada antrean analis.
* **Keterbatasan (*System Limitations*):** Nilai metrik sempurna (`F1 = 1.0`, `FPR = 0`) dihasilkan pada data telemetri sintetis yang terpisah jelas antar kelas. Pengujian di lingkungan produksi memerlukan validasi lanjutan menggunakan dataset lalu lintas riil (seperti `CIC-IDS2017` atau `UNSW-NB15`) serta mekanisme *re-training* berkala untuk mengatasi *concept drift*.
* **Pengembangan Lanjutan:** Integrasi dengan Elastic Security/Wazuh riil, Shuffle SOAR webhook, dan pemblokiran dinamis berbasis `iptables`/eBPF.

---

## 📚 Lisensi
Proyek ini dibuat semata-mata untuk keperluan akademik pada mata kuliah **PJ065 — Cyber Security (S2 Informatika PJJ)**.
