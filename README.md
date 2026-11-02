# SOC Dashboard

SOC is a Wazuh-powered security operations dashboard for monitoring alerts and agents, exploring events, and investigating endpoint, network, malware, file-integrity, MITRE ATT&CK, and vulnerability data.

The application is built with the Next.js App Router, React, TypeScript, Tailwind CSS, Recharts, and Lucide icons. Its interface uses SOC Dashboard branding with dark and light themes, a responsive navigation shell, and shared chart, filter, table, and event-detail components.

## What it includes

- **Command Center** — alert and severity KPIs, alert volume, agent health, a ranked critical/high triage queue, top source IPs and rules, and detection-module counts. The overview also reports Manager and Indexer connectivity and flags stale alert ingestion.
- **Alerts** — paginated Wazuh alerts with time range, severity, agent, host, rule, product, and source IP filters. Selecting an event opens its normalized fields and raw event.
- **All Logs / Discover** — search `wazuh-alerts-*` or `wazuh-archives-*` with Lucene query syntax, time and include/exclude filters, field discovery, configurable columns, a time histogram, document inspection, and CSV export. Search state is held in the URL for sharing.
- **Threat Hunting** — dashboard views for alert-level trends, MITRE techniques, authentication failures/successes, and top agents, plus a Discover-style events view.
- **Agents** — agent inventory and status counts, OS/group/version breakdowns, alert counts, sorting and filtering, agent details, and a deployment drawer that generates install/start commands for Linux, Windows, and macOS. It does not install agents itself.
- **Network Analysis** — source/destination IPs, allowed and blocked traffic, protocols, ports, possible port scanners, countries, firewall rules, conversations, and recent events, with filters that can be shared in the URL.
- **Detection modules** — data-backed dashboards and event views for File Integrity Monitoring (syscheck), malware (Rootcheck, VirusTotal, and YARA), MITRE ATT&CK, and vulnerability state records.
- **Shared analyst tools** — event detail drawers, live refresh controls, date range selection, chart-to-filter pivots, and consistent loading, empty, demo, and error states.

The navigation also contains scaffold pages for Incidents, Investigations, Threat Intelligence, Response Actions, Notifications, Rules, Noise Analysis, Reports, and Settings. These currently provide route placeholders and links; they are not connected workflows yet.

## Routes

| Route | Purpose |
| --- | --- |
| `/` | Command Center overview |
| `/alerts`, `/alerts/critical` | Alert explorer and critical-alert view |
| `/logs` | Discover event explorer |
| `/threat-hunting`, `/threat-hunting/events` | Threat-hunting dashboard and events |
| `/agents` | Agent inventory and deployment command generator |
| `/network` | Network and firewall analysis |
| `/fim`, `/fim/events` | File Integrity Monitoring dashboard and events |
| `/malware`, `/malware/events` | Malware dashboard and event search |
| `/mitre`, `/mitre/events` | MITRE ATT&CK dashboard and events |
| `/vulnerabilities` | Vulnerability detection dashboard and records |

Other navigation routes are scaffolds as noted above.

## Data flow

Browser pages call local Next.js API routes. Those server-side routes call the Wazuh Manager API for health, agent inventory, cluster data, and deployment settings, and the Wazuh Indexer/OpenSearch API for alerts, analytics, and event records. Manager and Indexer credentials stay in the server environment; they must not use `NEXT_PUBLIC_` variables.

The main server-side integration code lives in `lib/wazuh/`:

- `manager-client.ts` authenticates to the Manager, caches its bearer token briefly, maps agent and cluster data, and reads agent deployment settings.
- `indexer-client.ts` queries `wazuh-alerts-*` for alert tables, KPIs, trends, and top entities.
- `module-analytics.ts`, `malware-analytics.ts`, `network-analytics.ts`, `discover.ts`, and `threat-hunting.ts` build module-specific Indexer queries and map results for the UI.
- `query-builder.ts`, `param-parsers.ts`, `module-parsers.ts`, `field-mapping.ts`, and `alert-transform.ts` normalize filters, Wazuh field differences, and event records.

The local API routes are under `app/api/`: `/api/health`, `/api/alerts`, `/api/stats`, `/api/top-source-ips`, `/api/top-rules`, `/api/agents`, `/api/agents/alerts`, `/api/agents/deploy`, `/api/cluster`, `/api/discover`, `/api/discover/fields`, `/api/discover/field-values`, `/api/threat-hunting`, `/api/network`, `/api/fim`, `/api/malware`, `/api/mitre`, and `/api/vulnerabilities` (with module event routes where applicable). They return UI-friendly connected, demo, or error states.

## Configuration

Create `.env.local` in the project root and set the Wazuh endpoints and credentials:

```dotenv
WAZUH_MANAGER_URL=https://your-manager:55000
WAZUH_API_USERNAME=your-manager-api-user
WAZUH_API_PASSWORD=your-manager-api-password

WAZUH_INDEXER_URL=https://your-indexer:9200
WAZUH_INDEXER_USERNAME=your-indexer-user
WAZUH_INDEXER_PASSWORD=your-indexer-password
```

Optional settings:

| Variable | Purpose |
| --- | --- |
| `WAZUH_MANAGER_SERVER_NAME` | TLS server name for the Manager endpoint |
| `WAZUH_INDEXER_SERVER_NAME` | TLS server name for the Indexer endpoint |
| `WAZUH_TLS_SERVER_NAME` | Shared fallback TLS server name |
| `WAZUH_AGENT_ENROLL_ADDRESS` | Address shown in generated agent-install commands; defaults to the Manager URL hostname |

The app can start without credentials and reports a `Demo / Not Connected` state. Wazuh field names vary between integrations; adjust product/vendor mappings in `lib/wazuh/field-mapping.ts` and query fields in `lib/wazuh/query-builder.ts` for your deployment.

**TLS note:** the custom HTTPS client in `lib/wazuh/http-client.ts` currently disables certificate verification. Review this before exposing the application outside a trusted network.

## Run locally

```bash
npm install
npm run dev
```

Open <http://localhost:3000>.

Available npm scripts:

```bash
npm run build
npm run start
npm run lint
```

## Run with Docker

Docker Compose builds the production Next.js standalone output and runs it as a non-root user. It also starts an SSH tunnel sidecar for the Wazuh Indexer at `172.17.106.6:9200`, so you do not need to open a separate tunnel terminal. The app reaches the Indexer through that sidecar. Wazuh API settings from `.env.local` are passed to the app at runtime; secrets and SSH keys are excluded from Git and the Docker build context.

```bash
# .env.local must contain your Wazuh endpoints and credentials (see Configuration).
# .env must contain the absolute paths to your SSH private key and known_hosts file:
#   SSH_PRIVATE_KEY_PATH=/home/your-user/.ssh/id_ed25519
#   SSH_KNOWN_HOSTS_PATH=/home/your-user/.ssh/known_hosts
#   MAXMIND_ACCOUNT_ID=123456
#   MAXMIND_LICENSE_KEY=your-license-key
docker compose up --build -d
```

The tunnel uses SSH key authentication so Compose can run detached without an interactive password prompt. If you currently authenticate with a password, configure a key once. On your computer, create a key if needed and install its public key on the Wazuh host:

```bash
ssh-keygen -t ed25519
ssh-copy-id -i ~/.ssh/id_ed25519.pub tsl@172.17.106.6
```

The `ssh-copy-id` step asks for your SSH password once. Confirm the host key through your normal trusted process before accepting it. For this detached setup, use a dedicated key with an empty passphrase (press Enter at both passphrase prompts); keep the file readable only by your user (`chmod 600 ~/.ssh/id_ed25519`). Then set `SSH_PRIVATE_KEY_PATH` and `SSH_KNOWN_HOSTS_PATH` in `.env` to the absolute paths of the private key and trusted `known_hosts` file. The key file is mounted read-only into the tunnel container. The remote host must be reachable from Docker and have the Indexer listening on its own `127.0.0.1:9200`.

Open <http://localhost:3000>. To view the app logs or stop the container:

```bash
docker compose logs -f app
docker compose down
```

The `Dockerfile`, `compose.yaml`, and `.dockerignore` define the production image, local Compose service, and files excluded from the build context. `next.config.mjs` enables Next.js standalone output for the production image.

## GeoIP enrichment

Public source and destination IPs are enriched with country, region, city, latitude/longitude and ASN/organization from the free MaxMind GeoLite2 City and ASN databases. Lookups happen in the dashboard (`/api/geoip`), so they work for old and new events without changing Wazuh. Private IPs are shown as "Internal network".

1. Create a free account at [maxmind.com](https://www.maxmind.com/en/geolite2/signup) and generate a license key (Account → Manage License Keys).
2. Add `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` to the project-root `.env`.
3. Run `docker compose up --build -d`. The `geoipupdate` container downloads the databases into the shared `geoip` volume and refreshes them every 72 hours; the app picks up new files within 5 minutes.

For `npm run dev`, download `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` into a folder and set `GEOIP_DB_DIR=/path/to/folder` in `.env.local`. Without the databases the dashboard still works; location details are simply not shown.

## Project structure

```text
app/                  Next.js pages, layout, styles, and API routes
components/           SOC shell, dashboards, Discover UI, and shared components
lib/wazuh/            Manager/Indexer clients, query builders, analytics, and types
lib/discover/         Date math and document-field helpers
public/               Static brand assets
types/                TypeScript declarations
```

`.env.local`, dependency folders, Next.js output, and TypeScript build cache are excluded by `.gitignore`. Keep real credentials in local or deployment secrets, never in Git.
