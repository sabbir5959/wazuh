# Wazuh SOC Dashboard

Single-page SOC overview built with Next.js, React, TypeScript, and Tailwind CSS.

## Configuration

Create a local `.env` file from `.env.example` and set the Wazuh URLs and credentials:

- `WAZUH_MANAGER_URL` - Wazuh Manager API base URL
- `WAZUH_INDEXER_URL` - Wazuh Indexer / OpenSearch API base URL
- `WAZUH_API_USERNAME` / `WAZUH_API_PASSWORD` - Manager API credentials
- `WAZUH_INDEXER_USERNAME` / `WAZUH_INDEXER_PASSWORD` - Indexer credentials

If your Wazuh HTTPS endpoints are fronted by an internal certificate or SNI-based proxy, you can also set:

- `WAZUH_MANAGER_SERVER_NAME` - optional TLS SNI name for the Manager API
- `WAZUH_INDEXER_SERVER_NAME` - optional TLS SNI name for the Indexer API
- `WAZUH_TLS_SERVER_NAME` - shared fallback SNI name for both services

Do not prefix these values with `NEXT_PUBLIC_`.

## Run

```bash
npm install
npm run dev
```

Open the app at `http://localhost:3000`.

## API Routes Used

The browser only calls local Next.js API routes:

- `/api/health`
- `/api/alerts`
- `/api/stats`
- `/api/top-source-ips`
- `/api/top-rules`
- `/api/agents`
- `/api/cluster`

## Wazuh Endpoints Used

The server-side routes talk to Wazuh Manager and Wazuh Indexer only from the backend.

Manager endpoints currently used include:

- `/security/user/authenticate`
- `/manager/status`
- `/agents`
- `/cluster/nodes`

Indexer queries target the `wazuh-alerts-*` index pattern.

## Filtering

Filters are sent to the backend and translated into server-side OpenSearch queries. The query builder in `lib/wazuh/query-builder.ts` controls:

- time range
- severity
- product/vendor selection
- source IP
- rule ID

## Field Mapping

Customize environment-specific field mapping in `lib/wazuh/field-mapping.ts`.
This is where product values and alternate alert fields should be adjusted for your Wazuh deployment.

## Notes

If credentials are missing, the app stays buildable and shows a `Demo / Not Connected` state instead of exposing secrets or raw backend errors.
