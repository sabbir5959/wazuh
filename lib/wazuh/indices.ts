// Which indices the dashboard reads.
//
// Wazuh's own defaults are the fallbacks, so a stock deployment needs no configuration. Point the
// dashboard at a different Wazuh (or at a custom index template that renames the alert indices) by
// setting these in the environment:
//
//   WAZUH_ALERTS_INDEX=wazuh-alerts-*
//   WAZUH_ARCHIVES_INDEX=wazuh-archives-*
//   WAZUH_VULNERABILITIES_INDEX=wazuh-states-vulnerabilities-*
//
// Read per call rather than captured at module load, so a restart with new values is enough and no
// value is baked into the build. Server-only: index names never reach the browser, pages send the
// source alias ("alerts" / "archives") and the server resolves it here.

function read(name: string, fallback: string): string {
  const value = process.env[name]?.trim();
  return value && value.length > 0 ? value : fallback;
}

export const alertsIndex = () => read('WAZUH_ALERTS_INDEX', 'wazuh-alerts-*');
export const archivesIndex = () => read('WAZUH_ARCHIVES_INDEX', 'wazuh-archives-*');
export const vulnerabilitiesIndex = () => read('WAZUH_VULNERABILITIES_INDEX', 'wazuh-states-vulnerabilities-*');

export const alertsSearchPath = () => `/${alertsIndex()}/_search`;
export const vulnerabilitiesSearchPath = () => `/${vulnerabilitiesIndex()}/_search`;
