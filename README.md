# SOC Dashboard

SOC is a Wazuh-powered security operations dashboard for monitoring alerts and agents, exploring events, and investigating endpoint, network, malware, file-integrity, MITRE ATT&CK, and vulnerability data.

The application is built with the Next.js App Router, React, TypeScript, Tailwind CSS, Recharts, and Lucide icons. Its interface uses SOC Dashboard branding with dark and light themes, a responsive navigation shell, and shared chart, filter, table, and event-detail components.

## What it includes

- **Command Center** — alert and severity KPIs, alert volume, agent health, a ranked critical/high triage queue, top source IPs and rules, and detection-module counts. The overview also reports Manager and Indexer connectivity and flags stale alert ingestion.
- **Alerts** — paginated Wazuh alerts with time range, severity, agent, host, rule, product, and source IP filters. Selecting an event opens its normalized fields and raw event.
- **All Logs / Discover** — search the alerts or archives index with Lucene query syntax, time and include/exclude filters, field discovery, configurable columns, a time histogram, document inspection, and CSV export. Search state is held in the URL for sharing.
- **Threat Hunting** — dashboard views for alert-level trends, MITRE techniques, authentication failures/successes, and top agents, plus a Discover-style events view.
- **Agents** — agent inventory and status counts, OS/group/version breakdowns, alert counts, sorting and filtering, agent details, and a deployment drawer that generates install/start commands for Linux, Windows, and macOS. It does not install agents itself.
- **Network Analysis** — source/destination IPs, allowed and blocked traffic, protocols, ports, possible port scanners, countries, firewall rules, conversations, and recent events, with filters that can be shared in the URL.
- **Detection modules** — data-backed dashboards and event views for File Integrity Monitoring (syscheck), malware (Rootcheck, VirusTotal, and YARA), MITRE ATT&CK, and vulnerability state records.
- **Shared analyst tools** — event detail drawers, live refresh controls, date range selection, chart-to-filter pivots, and consistent loading, empty, demo, and error states.

The navigation also contains scaffold pages for Response Actions, Notifications, Rules, Noise Analysis, Reports, and Settings. These currently provide route placeholders and links; they are not connected workflows yet.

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
| `/incidents`, `/incidents/[id]` | Incident queue, suggestions, and case detail |

Other navigation routes are scaffolds as noted above.

## Data flow

Browser pages call local Next.js API routes. Those server-side routes call the Wazuh Manager API for health, agent inventory, cluster data, and deployment settings, and the Wazuh Indexer/OpenSearch API for alerts, analytics, and event records. Manager and Indexer credentials stay in the server environment; they must not use `NEXT_PUBLIC_` variables.

The main server-side integration code lives in `lib/wazuh/`:

- `manager-client.ts` authenticates to the Manager, caches its bearer token briefly, maps agent and cluster data, and reads agent deployment settings.
- `indexer-client.ts` queries the alerts index for alert tables, KPIs, trends, and top entities.
- `indices.ts` resolves which indices to read (`wazuh-alerts-*` and friends by default, overridable per environment). Pages and shareable URLs name a source — `alerts` or `archives` — and the server turns that into the configured pattern, so index names never reach the browser.
- `module-analytics.ts`, `malware-analytics.ts`, `network-analytics.ts`, `discover.ts`, and `threat-hunting.ts` build module-specific Indexer queries and map results for the UI.
- `query-builder.ts`, `param-parsers.ts`, `module-parsers.ts`, `field-mapping.ts`, and `alert-transform.ts` normalize filters, Wazuh field differences, and event records.

The local API routes are under `app/api/`: `/api/health`, `/api/alerts`, `/api/stats`, `/api/top-source-ips`, `/api/top-rules`, `/api/agents`, `/api/agents/alerts`, `/api/agents/deploy`, `/api/cluster`, `/api/discover`, `/api/discover/fields`, `/api/discover/field-values`, `/api/threat-hunting`, `/api/network`, `/api/fim`, `/api/malware`, `/api/mitre`, and `/api/vulnerabilities` (with module event routes where applicable). They return UI-friendly connected, demo, or error states.

## Configuration

Two files, both ignored by Git. `.env.local.example` and `.env.example` are committed templates — copy them and fill in your values.

| File | Read by | Holds |
| --- | --- | --- |
| `.env.local` | the app | Wazuh endpoints and credentials, index names, integrations |
| `.env` | Docker Compose | tunnel on/off, SSH tunnel target and key paths, MaxMind keys |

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
| `WAZUH_ALERTS_INDEX` | Alerts index pattern; defaults to `wazuh-alerts-*` |
| `WAZUH_ARCHIVES_INDEX` | Archives index pattern; defaults to `wazuh-archives-*` |
| `WAZUH_VULNERABILITIES_INDEX` | Vulnerability state index; defaults to `wazuh-states-vulnerabilities-*` (Wazuh 4.8+) |
| `INCIDENTS_DATA_DIR` | Where incidents, reports, settings and accounts are stored; defaults to `./data` |

The app can start without credentials and reports a `Demo / Not Connected` state. Wazuh field names vary between integrations; adjust product/vendor mappings in `lib/wazuh/field-mapping.ts` and query fields in `lib/wazuh/query-builder.ts` for your deployment.

### Pointing the dashboard at another Wazuh

No Wazuh host is hardcoded: endpoints, credentials and index names all come from the environment, so switching is an env change and a restart — no code edit, no rebuild of the browser bundle.

1. Check what is reachable from this machine. `nc -zv HOST 9200` and `nc -zv HOST 55000`: if both answer, no tunnel is needed.
2. Set `WAZUH_MANAGER_URL`, `WAZUH_API_USERNAME`, `WAZUH_API_PASSWORD`, `WAZUH_INDEXER_URL`, `WAZUH_INDEXER_USERNAME` and `WAZUH_INDEXER_PASSWORD` in `.env.local`.
3. Only if a port is not reachable, enable the tunnel — see [Run with Docker](#run-with-docker).
4. Only if that deployment renames its indices, set `WAZUH_ALERTS_INDEX` and friends.
5. Restart: `docker compose up -d --build`, or restart `npm run dev`.

Give a second environment its own `INCIDENTS_DATA_DIR` (or its own `COMPOSE_PROJECT_NAME` under Compose). Incidents, investigations, the report archive and dashboard accounts reference the alerts of one deployment, so sharing a data directory between two Wazuh instances mixes records that no longer resolve.

What still needs a real Wazuh Manager: Agents, agent deployment, Response Actions, the rule tester, cluster health and manager status. Pages that read the Indexer only — Discover, Alerts, Threat Hunting, MITRE, Network, Malware, FIM, Vulnerabilities, Reports — work against any Wazuh index set the credentials can read. A non-Wazuh log store with different field names would need more than configuration: the aggregations in `lib/wazuh/*-analytics.ts` and the severity scale in `lib/wazuh/severity.ts` assume Wazuh's schema (`rule.level` 0–15, `rule.groups`, `rule.mitre.*`).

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

Docker Compose builds the production Next.js standalone output and runs it as a non-root user. `compose.yaml` names no Wazuh host: the app takes its endpoints and credentials from `.env.local` at runtime. Secrets and SSH keys are excluded from Git and the Docker build context.

```bash
# .env.local: Wazuh endpoints and credentials (see Configuration).
# .env: Compose settings — tunnel on/off, SSH key paths, MaxMind keys (see .env.example).
docker compose up --build -d
```

Open <http://localhost:3000>.

### Optional SSH tunnel

`compose.tunnel.yaml` adds a tunnel sidecar for a Wazuh host whose ports are not reachable from this machine — a VM where the Indexer listens on its own `127.0.0.1:9200` only. Enable it in `.env`, where Compose reads `COMPOSE_FILE`, so no `-f` flags are needed:

```dotenv
COMPOSE_FILE=compose.yaml:compose.tunnel.yaml
WAZUH_SSH_TARGET=user@10.0.0.5
WAZUH_SSH_REMOTE_HOST=127.0.0.1
WAZUH_INDEXER_REMOTE_PORT=9200
WAZUH_MANAGER_REMOTE_PORT=55000
SSH_PRIVATE_KEY_PATH=/home/your-user/.ssh/id_ed25519
SSH_KNOWN_HOSTS_PATH=/home/your-user/.ssh/known_hosts
```

The sidecar forwards both ports. While it is active the app reads the Indexer at `https://wazuh-tunnel:9200` (set in `compose.tunnel.yaml`, it overrides `.env.local`). The Manager is not overridden: keep the real host URL in `.env.local` if port 55000 is directly reachable, or set `WAZUH_MANAGER_URL=https://wazuh-tunnel:55000` if it needs the tunnel too. Comment `COMPOSE_FILE` out when no tunnel is needed — then the app connects straight to the URLs in `.env.local`.

For `npm run dev` there is no sidecar; open the tunnel yourself and point `.env.local` at it:

```bash
ssh -N -L 9200:127.0.0.1:9200 user@10.0.0.5   # then WAZUH_INDEXER_URL=https://127.0.0.1:9200
```

The tunnel uses SSH key authentication so Compose can run detached without an interactive password prompt. If you authenticate with a password, configure a key once per Wazuh host — create a key if needed and install its public key there:

```bash
ssh-keygen -t ed25519
ssh-copy-id -i ~/.ssh/id_ed25519.pub user@10.0.0.5
```

The `ssh-copy-id` step asks for your SSH password once. Confirm the host key through your normal trusted process before accepting it, and make sure the host key ends up in the `known_hosts` file named by `SSH_KNOWN_HOSTS_PATH` — the sidecar runs with `StrictHostKeyChecking=yes` and will not prompt. For this detached setup use a dedicated key with an empty passphrase (press Enter at both passphrase prompts); keep the file readable only by your user (`chmod 600 ~/.ssh/id_ed25519`). The key is mounted read-only into the tunnel container.

To view the app logs or stop the containers:

```bash
docker compose logs -f app
docker compose down
```

The `Dockerfile`, `compose.yaml`, `compose.tunnel.yaml`, and `.dockerignore` define the production image, the Compose services, the optional tunnel overlay, and the files excluded from the build context. `next.config.mjs` enables Next.js standalone output for the production image.

## GeoIP enrichment

Public source and destination IPs are enriched with country, region, city, latitude/longitude and ASN/organization from the free MaxMind GeoLite2 City and ASN databases. Lookups happen in the dashboard (`/api/geoip`), so they work for old and new events without changing Wazuh. Private IPs are shown as "Internal network".

1. Create a free account at [maxmind.com](https://www.maxmind.com/en/geolite2/signup) and generate a license key (Account → Manage License Keys).
2. Add `MAXMIND_ACCOUNT_ID` and `MAXMIND_LICENSE_KEY` to the project-root `.env`.
3. Run `docker compose up --build -d`. The `geoipupdate` container downloads the databases into the shared `geoip` volume and refreshes them every 72 hours; the app picks up new files within 5 minutes.

For `npm run dev`, download `GeoLite2-City.mmdb` and `GeoLite2-ASN.mmdb` into a folder and set `GEOIP_DB_DIR=/path/to/folder` in `.env.local`. Without the databases the dashboard still works; location details are simply not shown.

## Threat Intelligence

`/threat-intelligence` ranks every public IP seen in Wazuh alerts (as source or destination) by a 0–100 risk score, lists files the Wazuh VirusTotal integration flagged as malicious, and looks up any IP, domain, or MD5/SHA1/SHA256 hash (defanged forms such as `1.2.3[.]4` are accepted). The score adds rule severity, Tor/VPN/hosting membership, outbound contact from internal hosts, how many hosts the IP touched, AbuseIPDB confidence, and OTX pulses, and subtracts 10 when 95% or more of the traffic was blocked; 60+ is malicious and 30+ suspicious. Each row lists the reasons behind its score.

GeoIP and the Tor/VPN/hosting lists work without configuration. Three free reputation feeds are optional; add their keys to `.env.local` and restart the app:

| Variable | Feed | Used for |
| --- | --- | --- |
| `ABUSEIPDB_API_KEY` | [AbuseIPDB](https://www.abuseipdb.com/register) | IP abuse confidence. The 25 highest-scoring IPs are checked on each load (cached for 24 hours, background checks capped at 800 a day), plus manual lookups. |
| `OTX_API_KEY` | [AlienVault OTX](https://otx.alienvault.com/accounts/signup) | Threat pulses for IPs, domains, and hashes. Same top-25 enrichment, plus lookups. |
| `VIRUSTOTAL_API_KEY` | [VirusTotal](https://www.virustotal.com/gui/join-us) | Engine detections for IPs, domains, and hashes. Manual lookups only, because the free tier allows 4 requests a minute. |

Private IP addresses are never sent to external feeds. Looked-up domains and hashes are sent to OTX and VirusTotal when those keys are set.

## Incidents

`/incidents` is the case queue. Wazuh has no incident records, so the dashboard stores them itself in `incidents.json` under `INCIDENTS_DATA_DIR` (default `./data`; the `incidents` volume under Docker). Nothing is written to the Indexer. Back this file up like any other SOC record.

- **Suggestions** group level 8+ alerts by agent and source IP, leaving out vulnerability findings and the manager agent (`000`), whose alerts include forwarded syslog. A group needs one critical alert (level 12+) or 10 or more high alerts. Groups covered by an active incident are hidden, and a closed incident hides its entities until newer alerts arrive.
- **Workflow** moves through Open, Investigating, Contained, Resolved, and False positive. Resolved and False positive require a note. Each change is recorded in the incident's activity log.
- **Evidence** on the detail page is queried live from Wazuh for the incident's entities, from the first correlated alert until the incident closed.

The dashboard has no login, so names in the activity log are whatever the analyst typed in "Acting as". Treat them as unverified until authentication is added.

## Reports and email

Reports → **Report Archive** keeps the automatic daily report (saved just after midnight in the platform timezone), reports saved from the Reports page, and escalations built on **Escalate to Senior**. Each one downloads as PDF, HTML, CSV or JSON, and can be emailed or posted to Discord. Saved reports live in `INCIDENTS_DATA_DIR/reports/`.

Email goes out over SMTP from the team mailbox (the same account used in webmail) with the PDF attached. Add the mailbox's SMTP settings to `.env.local` and restart the app:

```dotenv
SMTP_HOST=mail.example.com      # the mail server's SMTP host
SMTP_PORT=587                   # 587 (STARTTLS) or 465 (SMTP_SECURE=true)
SMTP_USER=soc@paynext.com.bd
SMTP_PASS=mailbox-password
# Optional
SMTP_FROM=soc@paynext.com.bd    # address only; defaults to SMTP_USER
SMTP_SECURE=true                # for port 465
SMTP_TLS_SERVER_NAME=           # certificate name, if it differs from SMTP_HOST
SMTP_TLS_INSECURE=false         # true only for a self-signed mail server certificate
# Save a copy of each sent email in the mailbox's Sent folder (IMAP, same login)
IMAP_HOST=mail.example.com
IMAP_PORT=993
IMAP_SENT_FOLDER=Sent
# Name suggestions in To/CC from Zimbra (directory + contacts, same login); defaults to https://IMAP_HOST
ZIMBRA_URL=https://mail.example.com
```

Default recipients, the daily-report email and the webmail link are set on the Report Archive page. Without SMTP, "Email to senior" helps send the report from webmail instead (download the PDF, open webmail, paste the message).

## Users, roles and sign-in

Every page and API needs a signed-in account (`middleware.ts` checks each request).

- **First start:** if there are no accounts, an `admin` account is created and its one-time password is printed once to the server log (`docker logs wazuh-app-1`). Sign in and choose a new password.
- **Adding people:** *Administration → Users & Roles*. The admin picks a name, username and role; the dashboard generates a one-time password, shown once. The user must choose their own password at first sign-in. Nobody can read a password afterwards; an admin can only **reset** it (new one-time password, user is signed out).
- **Roles:** built-in SOC roles (Administrator, SOC Manager, Analyst L1–L3, Threat Hunter, Read-only Trainee) plus custom roles. Each module is set to *No access*, *View* or *View & change*. The Administrator role always has full access and cannot be edited.
- **Storage:** `INCIDENTS_DATA_DIR/auth.json` (scrypt password hashes, owner-only file) and `auth-secret` (cookie signing key, created automatically). Sessions last 12 hours; a password change, reset or disable signs that user out everywhere.
- **Brute force:** 5 wrong passwords for one username from one address lock it for 5 minutes.

| Variable | Purpose |
| --- | --- |
| `AUTH_SECRET` | Optional cookie signing key (32+ characters). Without it a random key is kept in the data directory. |
| `AUTH_RESET_ADMIN=true` | Locked out? Restart with this set: `admin` gets a new one-time password in the log. Remove it again afterwards. |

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
