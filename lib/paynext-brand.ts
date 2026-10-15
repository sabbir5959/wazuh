import packageJson from '../package.json';

export const PAYNEXT_BRAND = {
  companyName: 'PayNext',
  platformName: 'PayNext SOC',
  platformSubtitle: 'Security Operations Center',
  introTitle: 'Welcome to PayNext SOC',
  introSubtitle: 'Centralized security monitoring, detection, investigation and response for the PayNext environment.',
  environmentLabel: 'Production / SOC Environment',
  wazuhLabel: 'Wazuh Cluster: Connected',
  wazuhSourceLabel: 'Wazuh-powered security monitoring platform',
  appVersion: packageJson.version,
  pageTitle: 'PayNext SOC',
  pageDescription: 'PayNext Security Operations Center built on Wazuh for monitoring, triage, investigation, and response.'
} as const;