import packageJson from '../package.json';

export const PAYNEXT_BRAND = {
  companyName: 'SOC Dashboard',
  platformName: 'SOC Dashboard',
  platformSubtitle: 'Security Operations Center',
  introTitle: 'Welcome to SOC Dashboard',
  introSubtitle: 'Centralized security monitoring, detection, investigation and response.',
  environmentLabel: 'Production / SOC Environment',
  wazuhLabel: 'Wazuh Cluster: Connected',
  wazuhSourceLabel: 'Wazuh-powered security monitoring platform',
  appVersion: packageJson.version,
  pageTitle: 'SOC Dashboard',
  pageDescription: 'Security Operations Center built on Wazuh for monitoring, triage, investigation, and response.'
} as const;
