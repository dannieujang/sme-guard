# SME Guard v2

A lightweight, self-hosted web application honeypot and threat visibility dashboard built for Small and Medium Enterprises (SMEs).

SME Guard deploys a realistic WordPress decoy to attract automated scanners, credential-stuffing bots, and web exploit probes, classifies incoming payloads in real time, and translates technical attack logs into plain-English insights for non-technical business owners.
<img width="1256" height="948" alt="image" src="https://github.com/user-attachments/assets/07d0d9f8-d8d4-4dbf-9af5-ea92f837e5d0" />

---

## Architecture

SME Guard separates the public-facing decoy from the authenticated management dashboard, using SQLite in Write-Ahead Logging (WAL) mode as a concurrent data layer:

```text
Internet / Scanners
        │
        ▼ (Port 8080 - Public Decoy)
┌───────────────────────────┐
│   WordPress Honeypot      │  Spoofs Apache/PHP/WordPress headers
│   (honeypot/app.py)       │  Captures paths, queries, headers & POST bodies
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│   Classification & GeoIP  │  URL-decodes payloads, matches regex rules,
│   (core/classifier.py)    │  resolves Country & ISP via cached GeoIP
└─────────────┬─────────────┘
              │
              ▼
┌───────────────────────────┐
│   SQLite (WAL Mode)       │  Indexed storage allowing simultaneous
│   (data/sme_guard.db)     │  decoy writes and dashboard reads
└─────────────┬─────────────┘
              │
              ▼ (Port 5000 - Authenticated UI)
┌───────────────────────────┐
│   Threat Dashboard        │  KPI summary, Chart.js analytics,
│   (dashboard/app.py)      │  payload inspector modal & CSV report export
└───────────────────────────┘
```

---

## Key Design Decisions (v1 to v2 Improvements)

This project started as a 2026 Computer Science Final Year Project deployed on a 1 vCPU / 1 GB RAM cloud instance, where a 27-day live run captured 1,249 real attack attempts from 267 unique IPs. Version 2 refactors the architecture to remove operational clutter:

* **Direct SQLite WAL Writes (Removed Log Tail-Polling):** Version 1 wrote raw HTTP requests to a flat text file and ran a separate background worker (`pipeline.py`) to poll and parse lines into SQLite. Version 2 classifies events in memory and writes directly to SQLite with `PRAGMA journal_mode=WAL`, eliminating duplicate-log edge cases and cutting out a background process.
* **Obfuscation-Aware Rule Engine:** Incoming URLs, query strings, and POST payloads are URL-decoded (`urllib.parse.unquote`) before regex matching so encoded probes (such as `%3Cscript%3E` or `UNION%20SELECT`) are flagged accurately.
* **Cached GeoIP & ISP Enrichment:** Replaced static IP-prefix lookup tables with an `lru_cache`-backed IP lookup (`core/geoip.py`) that resolves both country and hosting provider/ISP while avoiding redundant API calls during brute-force bursts.
* **Deceptive Server Fingerprinting:** Overrides Flask's default `Werkzeug` server header with standard `Apache/2.4.58` and `PHP/8.1.2` headers alongside WordPress meta tags so automated scanners engage longer.
* **Fail-Fast Environment Configuration:** Dashboard credentials are loaded strictly from `.env` (excluded via `.gitignore`), refusing to start with hardcoded default passwords.

---

## Quick Start (Local Python)

1. **Clone the repository:**
   ```bash
   git clone [https://github.com/YOUR_USERNAME/sme-guard.git](https://github.com/YOUR_USERNAME/sme-guard.git)
   cd sme-guard
   ```

2. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

3. **Configure credentials:**
   Copy `.env.example` to `.env` and set your own dashboard login and session secret:
   ```bash
   cp .env.example .env
   ```

4. **Start the Honeypot (Terminal 1):**
   ```bash
   python honeypot/app.py
   ```
   The decoy listener starts on `http://0.0.0.0:8080`.

5. **Start the Dashboard (Terminal 2):**
   ```bash
   python dashboard/app.py
   ```
   Open `http://127.0.0.1:5000` in your browser and sign in with the credentials from your `.env` file.

6. **Populate Demo Attack Data (Optional):**
   Run the included simulator to fire realistic SQLi, XSS, `.env` probe, and brute-force requests at your local honeypot:
   ```bash
   python scripts/simulate_attacks.py
   ```

---

## Deployment with Docker Compose

To run both services in isolated containers with automatic restarts on a Linux cloud server:

```bash
cp .env.example .env
# Edit .env with strong credentials, then launch:
docker compose up -d --build
```

* **Honeypot Decoy:** Exposed on port `8080` (no access to `.env` secrets)
* **Admin Dashboard:** Exposed on port `5000`

---

## Attack Classification Categories

| Severity | Category | Trigger Examples |
| :--- | :--- | :--- |
| **HIGH** | SQL Injection | `UNION SELECT`, `OR 1=1`, `SLEEP()`, `DROP TABLE` |
| **HIGH** | Cross-Site Scripting (XSS) | `<script>`, `onerror=`, `javascript:`, `document.cookie` |
| **HIGH** | Malware / Code Injection | `php://input`, `eval()`, `base64_decode`, `wget`, `../../` |
| **HIGH** | Brute Force | `POST` credential submissions to `/wp-login.php` or `/xmlrpc.php` |
| **MEDIUM** | Admin Probe | Scans targeting `/wp-admin`, `/phpmyadmin`, `/cpanel` |
| **MEDIUM** | Sensitive File Probe | Requests for `/.env`, `/.git`, `/wp-config`, `.sql` or `.bak` dumps |
| **LOW** | Plugin / CMS Probe | Enumeration of `/wp-content/plugins` or `/wp-json/wp/v2/users` |
| **LOW** | Reconnaissance | General endpoint scanning and known scanner user-agents (`sqlmap`, `Nikto`, `WPScan`, `Nuclei`) |

---

## Future Scaling (Multi-Tenant SaaS Path)

While SME Guard is currently built as a single-tenant self-hosted tool so each organization retains full isolation over its telemetry, extending it to a hosted multi-tenant model requires adding a `tenants` table with a `tenant_id` foreign key on `attacks`, routing incoming decoy traffic by subdomain or API token, and replacing single-user `.env` authentication with hashed database user accounts.
