<h1 align="center"> Cyberthreat Visualizer (Basic Prototype)</h1>

<p align="center">
  <strong>Real-time 3D cyber threat intelligence dashboard powered by multi-source OSINT APIs and AI classification</strong>
</p>

<p align="center">
  <img alt="Node.js" src="https://img.shields.io/badge/Node.js-20.19%2B-339933?logo=nodedotjs&logoColor=white">
  <img alt="React" src="https://img.shields.io/badge/React-18-61DAFB?logo=react&logoColor=black">
  <img alt="Vite" src="https://img.shields.io/badge/Vite-7-646CFF?logo=vite&logoColor=white">
  <img alt="License" src="https://img.shields.io/badge/license-MIT-blue">
</p>

---

##  Description

Cyberthreat Visualizer is a full-stack SOC (Security Operations Center) dashboard that aggregates live threat intelligence from multiple OSINT sources, AbuseIPDB, AlienVault OTX, Shodan, and IPInfo and renders the data on an interactive 3D globe. Incoming threat events are automatically classified into attack categories (DDoS, Malware, Port Scan) using a rule-based scoring engine augmented by a Gemini AI or OpenAI layer. The dashboard surface includes real-time arc animations on the globe, a threat feed panel, analyst-grade detail cards, and an AI-powered threat report generator.

<img width="1440" height="900" alt="Dark dashboard with example provider counters, a satellite globe, filtered threat feed and severity charts" src="docs/dashboard-dark.png" />

[Light theme preview](docs/dashboard.png) &middot; Both previews use example data.

### On-demand Gemini on a personal laptop

With a free-tier Gemini API key in `server/.env`, run `npm run build` and then `npm run preview:gemini`. Open [the local dashboard](http://127.0.0.1:4878/). Expand a live row for **Run AI analysis**, or choose **Open report** and **Generate summary**. The local preview uses Gemini 3.5 Flash Lite. Google receives the country, scores and signal counts for requested analyses. The app omits the source IP from local Gemini prompts. Feed polling never triggers generation in this mode.

The preview binds to IPv4 loopback, checks the Host and browser origin, and accepts manual AI requests from the dashboard. Use it only on a trusted single-user laptop. Other programs on the same device can imitate browser headers. Do not forward or expose the port. Keep the project on the free tier if you want to avoid charges. The local limit of 5 requests per minute and 20 per rolling day counts attempts, including errors. The preview saves timestamps in the ignored `server/.local-gemini.json` and keeps the key server-side.

The standard API startup still requires the operator token and shared Upstash budget for AI requests.

### Reading the dashboard

The **API usage** panel refreshes with the health check on each visible live feed poll (normally every eight seconds). On smaller screens, select **Overview**. The numeric bars show the fraction used. A failed refresh marks previous readings as stale. The time beside an account reading shows its age.

| Source | What the panel measures |
| --- | --- |
| AbuseIPDB | Blacklist allowance from response headers and the separate local safety cap of four successful requests per UTC day |
| IPinfo | Monthly requests remaining and account limit |
| Shodan | Query credit balance and limit when supplied. Host lookup access is tracked separately |
| OTX | Successful calls today and any rate limit exposed in response headers |
| Gemini | Rolling local minute and 24-hour request limits |
| OpenAI | Attempts since startup and request limits from responses when available |
| Upstash | Local command attempts since startup |

The server checks IPinfo and Shodan account metadata in the background at most once every two minutes per process. Only numeric quota data and availability are retained. Other providers use existing calls or local counters. An unknown limit means the service supplied no usable cap. The dashboard never sends an AI prompt to measure usage.

Live routes connect up to 12 ranked sources to a monitoring node. The feed cannot identify victims. Hovering or selecting a lower-ranked source brings it onto the globe. The simulation uses separate historical scenarios. Reduced motion disables rotation, moving pulses and rings.

### Earth imagery

The globe uses locally hosted NASA Earth Observatory composites. The lighting and cloud motion are illustrative. The display does not report real-time weather or the current position of the Sun.

- [Blue Marble Next Generation, July 2004 with topography](https://assets.science.nasa.gov/content/dam/science/esd/eo/images/bmng/bmng-topography/july/world.topo.200407.3x5400x2700.jpg) from NASA Earth Observatory
- [Earth at Night, 2012](https://assets.science.nasa.gov/content/dam/science/esd/eo/images/imagerecords/79000/79765/dnb_land_ocean_ice.2012.3600x1800.jpg) from NASA Earth Observatory and NOAA, using Suomi NPP VIIRS data
- [Blue Marble cloud cover](https://assets.science.nasa.gov/content/dam/science/esd/eo/content-feature/bluemarble/images/cloud_combined_2048.jpg) from NASA Earth Observatory



---

## 🛠 Tech Stack

| Layer | Technology |
|---|---|
| Frontend framework | React 18 + Vite 7 |
| 3D globe | Globe.gl + Three.js |
| Styling | Tailwind CSS v4 |
| Charts | Recharts |
| Backend | Node.js + Express |
| Threat intel APIs | AbuseIPDB, AlienVault OTX, Shodan, IPInfo |
| AI classification | Google Gemini AI / OpenAI (configurable) |
| HTTP | node-fetch |
| Environment | dotenv |

---

##  Prerequisites

- **Node.js** `^20.19` or `>= 22.12` for the frontend tooling (Vite 7, Vitest 4); the Express server alone runs on 18+ ([download](https://nodejs.org/))
- **npm** `>= 9.x` (bundled with Node.js)
- API keys for at least one threat intelligence provider (see [Environment Variables](#-environment-variables) below)

---

##  Installation

```bash
# 1. Clone the repository
git clone https://github.com/your-username/cyberthreat-visualizer.git
cd cyberthreat-visualizer

# 2. Install frontend dependencies
npm install

# 3. Install backend dependencies
cd server && npm install && cd ..

# 4. Create your environment file
cp server/.env.example server/.env

# 5. Open server/.env and fill in your API keys
#    (see Environment Variables section below)
```

---

##  Running Locally

The frontend and backend are separate processes and must run **concurrently** in two terminal windows.

**Terminal 1 — Frontend (Vite dev server, port 5173):**
```bash
npm run dev
```

**Terminal 2 — Backend (Express API server, port 5000):**
```bash
node server/index.js
```

Then open [http://localhost:5173](http://localhost:5173) in your browser.

> **Note:** The backend must be running before the frontend can show live data. Without it the dashboard shows an "offline" state with a retry button and keeps retrying with backoff. **Simulation** mode (historical WannaCry and Mirai replays) works without the backend and is toggled manually in the header.
>
> The Vite dev and preview servers proxy `/api` to `http://localhost:5000`. To host the API elsewhere, set `VITE_API_BASE` (for example `https://api.example.com/api`) at build time.

---

##  Environment Variables

Copy `server/.env.example` to `server/.env` and populate the values below. The `.env` file is **never committed** to version control.

| Variable | Required | Description | Where to get it |
|---|---|---|---|
| `PORT` | No | Port the Express server listens on (default: `5000`) | — |
| `ABUSEIPDB_API_KEY` | Recommended | IP reputation lookups via AbuseIPDB | [abuseipdb.com/account/api](https://www.abuseipdb.com/account/api) |
| `IPINFO_API_KEY` | Recommended | IP geolocation and ASN data | [ipinfo.io/account/token](https://ipinfo.io/account/token) |
| `OTX_API_KEY` | Optional | AlienVault OTX threat pulses (works in public mode without key) | [otx.alienvault.com](https://otx.alienvault.com/api) |
| `SHODAN_API_KEY` | Optional | Exposed service and banner data | [account.shodan.io](https://account.shodan.io) |
| `AI_PROVIDER` | No | AI backend: `auto` \| `gemini` \| `openai` \| `off` (default: `auto`) | — |
| `GEMINI_API_KEY` | Optional | Google Gemini threat classification and report generation | [aistudio.google.com/app/apikey](https://aistudio.google.com/app/apikey) |
| `OPENAI_API_KEY` | Optional | OpenAI fallback for classification (GPT-4o-mini) | [platform.openai.com/api-keys](https://platform.openai.com/api-keys) |
| `GEMINI_MODEL` | No | Gemini model to use (default: `gemini-flash-latest`) | — |
| `GEMINI_MAX_RPM` / `GEMINI_MAX_RPD` | No | Local free-tier guard: max Gemini requests per minute / per day (defaults: `5` / `20`) | — |
| `AI_MODEL` | No | OpenAI model to use (default: `gpt-4o-mini`) | — |
| `AI_CLASSIFIER_TIMEOUT_MS` | No | Max ms to wait for AI before fallback (default: `800`) | — |
| `AI_REPORT_TIMEOUT_MS` | No | Max ms to wait for AI report generation, 1000-120000; `0` or unset = 10000 | — |
| `CORS_ORIGIN` | No | Comma-separated browser origins allowed to call the API (default: the local Vite dev/preview origins) | — |
| `AI_RATE_LIMIT_PER_MIN` | No | Per-client rate limit for `/api/analyze` and `/api/report` (default: `10`) | — |
| `THREATS_RATE_LIMIT_PER_MIN` | No | Per-client rate limit for `/api/threats` (default: `60`; the UI polls about 8 times a minute) | — |
| `ABUSE_REFRESH_MS` | No | How often the AbuseIPDB blacklist is refreshed; the default of 6 hours keeps free-plan quota safe | — |
| `SENSOR_LAT` / `SENSOR_LNG` | No | Location of the neutral monitoring node all arcs end at (default: `20` / `0`) | — |

See `server/.env.example` for the full list of advanced AI tuning parameters.

### Enable paid AI

The public feed uses the rule engine. To unlock automated AI classification, manual analysis, and AI report summaries, configure the following server settings and enter the operator token under **Overview → Data sources**. The dashboard keeps the token in memory for the page session. API clients send it as `Authorization: Bearer <token>` over HTTPS for deployed instances.

1. Generate `AI_ACCESS_TOKEN` with `node -e "console.log(require('node:crypto').randomBytes(32).toString('base64url'))"`. Share it only with authorized operators and keep it out of frontend environment variables.
2. Configure `UPSTASH_REDIS_REST_URL` and `UPSTASH_REDIS_REST_TOKEN` for a persistent, non-evicting Redis database. Every replica of the same deployment must share the database, `AI_BUDGET_REDIS_KEY`, and budget settings. Use a distinct key for each independent deployment. Keep the active key intact when restarting or deploying replicas.
3. Set `AI_DAILY_BUDGET_MICRO_USD`, `AI_CLASSIFY_COST_MICRO_USD` and `AI_REPORT_COST_MICRO_USD` to positive integers. One dollar is `1000000` micro-USD. For each operation, reserve enough to cover the most expensive enabled model's worst-case input and output, including billed reasoning tokens. Recheck these amounts when changing models, token caps, or pricing. OpenAI output caps are 140 tokens for classification and 280 for reports. Gemini requests set `maxOutputTokens` to 1024 and 2048 respectively. Configure provider-side spending controls where available to cover billing beyond this application's reservations.

Redis atomically reserves the configured amount before each provider attempt, including fallback. Reservations count toward one daily budget across both providers and all replicas, reset at midnight UTC, and are retained if the provider fails or times out. Cache hits do not spend budget. `/api/analyze` and `/api/report` return `401` for missing or invalid operator credentials, `429` when the daily budget is exhausted, and `503` when AI access or the budget store is unavailable. The live feed can continue with rule-based classification.

---

##  Features

- **Multi-source threat fusion** —> Aggregates events from AbuseIPDB, OTX, Shodan, and IPInfo in a single pipeline with deduplication
- **AI-powered classification** —> Gemini and/or OpenAI classify ambiguous threat signals into DDoS, Malware, or Scan categories; falls back to rule-based scoring when AI is unavailable
- **3D interactive globe** —> Animated attack arcs rendered in real time using Globe.gl and Three.js; click any arc to inspect the full threat record
- **SOC dashboard panels** —> Live threat feed with severity filters, a threat-level summary, top origins, an observation timeline, a severity mix, and data-source health
- **Fallback chain** —> Gracefully degrades: live APIs → cached or partial data → clearly labelled sample IPs when the AbuseIPDB list is unavailable; the UI shows a banner and badges partial data
- **Simulation mode** —> Replays historical incidents (WannaCry, Mirai) phase by phase with playback controls; runs entirely in the browser and is clearly labelled as illustrative
- **AI report generator** —> One-click incident report for any live threat (Gemini or OpenAI) with a MITRE ATT&CK mapping

---

## 🏗 Architecture Overview

```
┌──────────────────────────────────────────────────────────────┐
│                     External APIs                            │
│  AbuseIPDB │ AlienVault OTX │ Shodan │ IPInfo               │
└──────────────────────┬───────────────────────────────────────┘
                       │ HTTP
                       ▼
┌──────────────────────────────────────────────────────────────┐
│              Express Backend  (server/index.js)              │
│  • Composes the threat feed and AI classification            │
│  • REST: /api/threats /api/analyze /api/report /api/health   │
│  • Authorization, CORS, rate limiting, input validation      │
└──────────────────────┬───────────────────────────────────────┘
                       │ JSON over HTTP
                       ▼
┌──────────────────────────────────────────────────────────────┐
│             React Frontend  (src/)                           │
│  • Globe.gl 3D arc visualization                             │
│  • Dashboard panels and charts (Recharts)                    │
│  • Threat report dialog & manual AI analysis                 │
└──────────────────────────────────────────────────────────────┘
```

| Backend module | Responsibility |
|---|---|
| [`threat-providers.js`](server/threat-providers.js) | AbuseIPDB, OTX, Shodan, and IPinfo adapters, provider health, and daily usage counters |
| [`threat-aggregation.js`](server/threat-aggregation.js) | Candidate rotation, geo enrichment, request coalescing, and optional AI classification |
| [`threat-scoring.js`](server/threat-scoring.js) | Source weighting, score bands, and deterministic ranking |
| [`threat-feed.js`](server/threat-feed.js) | Shared refreshes within a process, bounded cache, and request deadlines |

The feed caches snapshots for 60 seconds per AI policy and threshold. A failed or slow refresh can serve a saved snapshot up to five minutes old. An HTTP request waits up to 15 seconds, after which the shared refresh can still complete for subsequent callers. `/api/health` reports cache hits, coalesced requests, stale replies, refresh failures, timeouts, and saturation. The browser refreshes provider health independently of threat data.

---

##  Known Limitations

- **API rate limits** —> Free-tier keys (especially AbuseIPDB and Shodan) impose strict rate limits. The AbuseIPDB list is cached for hours and per-IP enrichment for 30 minutes; when a source is unavailable its data is skipped and threats are badged as partial.
- **AI classification requires a valid key** —> With `AI_PROVIDER=auto` and no valid Gemini or OpenAI key configured, the system falls back to rule-based scoring automatically. No error is thrown, but classification depth is reduced.
- **Attack destinations are not observable** —> Threat feeds report sources, not victims, so every live arc ends at one neutral monitoring node instead of a made-up target country.
- **Simulation mode is illustrative** —> Scenario routes are hand-authored historical summaries, not telemetry, and are labelled as simulated.
- **Access model** — The rule-based feed is public. Paid AI uses a shared operator token and a Redis spending budget.
- **Process-local provider state** — Threat snapshots, enrichment, and HTTP rate limits are scoped to each Node.js process. `PROVIDER_USAGE_FILE` can point to a writable persistent volume for a single process's daily provider usage counters. The default is `server/.usage.json`.

---

##  Testing & Quality

```bash
npm test        # unit, component, and local HTTP tests (Vitest)
npm run lint    # ESLint
npm run build   # production build
```

The server tests use fixture credentials and stub outbound requests, so they do not call real APIs even if `server/.env` exists. The frontend build and test tooling need Node.js 20.19+ (or 22.12+). The Express server itself runs on Node.js 18+.

---

## 📄 License

This project is licensed under the **MIT License**. See [LICENSE](LICENSE) for details.
