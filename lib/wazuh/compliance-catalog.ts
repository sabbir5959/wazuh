// The regulatory frameworks Wazuh tags its rules with, and readable names for the requirements the
// rules actually reference. Client-safe: the page, the API and the report all read these lists.
//
// A requirement we have no title for still shows up — it falls back to the section it belongs to —
// so a Wazuh ruleset update can never hide a requirement from the page.

export const FRAMEWORKS = [
  { key: 'pci_dss', field: 'rule.pci_dss', label: 'PCI DSS', version: '3.2.1', blurb: 'Payment Card Industry Data Security Standard — the one a payment business is audited against.' },
  { key: 'gdpr', field: 'rule.gdpr', label: 'GDPR', version: '2016/679', blurb: 'EU General Data Protection Regulation — personal data handling.' },
  { key: 'hipaa', field: 'rule.hipaa', label: 'HIPAA', version: '164', blurb: 'US health information security rule.' },
  { key: 'nist_800_53', field: 'rule.nist_800_53', label: 'NIST 800-53', version: 'Rev 5', blurb: 'US federal control catalogue, widely used as a general security baseline.' },
  { key: 'tsc', field: 'rule.tsc', label: 'SOC 2 / TSC', version: '2017', blurb: 'Trust Services Criteria behind a SOC 2 report.' }
] as const;

export type FrameworkKey = (typeof FRAMEWORKS)[number]['key'];
export const FRAMEWORK_KEYS = FRAMEWORKS.map((item) => item.key) as FrameworkKey[];
export const frameworkFor = (key: string) => FRAMEWORKS.find((item) => item.key === key) ?? FRAMEWORKS[0];

// --- Section titles (the chapter a requirement sits in) -----------------------------------------

const PCI_SECTIONS: Record<string, string> = {
  '1': 'Install and maintain a firewall configuration',
  '2': 'Do not use vendor-supplied defaults',
  '3': 'Protect stored cardholder data',
  '4': 'Encrypt cardholder data across public networks',
  '5': 'Protect all systems against malware',
  '6': 'Develop and maintain secure systems',
  '7': 'Restrict access by business need to know',
  '8': 'Identify and authenticate access',
  '9': 'Restrict physical access to cardholder data',
  '10': 'Track and monitor all access',
  '11': 'Regularly test security systems and processes',
  '12': 'Maintain an information security policy'
};

const GDPR_SECTIONS: Record<string, string> = {
  II: 'Chapter II — Principles',
  III: 'Chapter III — Rights of the data subject',
  IV: 'Chapter IV — Controller and processor',
  V: 'Chapter V — Transfers to third countries'
};

const HIPAA_SECTIONS: Record<string, string> = {
  '164.308': 'Administrative safeguards',
  '164.310': 'Physical safeguards',
  '164.312': 'Technical safeguards',
  '164.314': 'Organisational requirements'
};

const NIST_SECTIONS: Record<string, string> = {
  AC: 'Access Control',
  AU: 'Audit and Accountability',
  CA: 'Assessment, Authorization and Monitoring',
  CM: 'Configuration Management',
  CP: 'Contingency Planning',
  IA: 'Identification and Authentication',
  IR: 'Incident Response',
  MA: 'Maintenance',
  MP: 'Media Protection',
  PE: 'Physical and Environmental Protection',
  PL: 'Planning',
  PS: 'Personnel Security',
  RA: 'Risk Assessment',
  SA: 'System and Services Acquisition',
  SC: 'System and Communications Protection',
  SI: 'System and Information Integrity'
};

const TSC_SECTIONS: Record<string, string> = {
  CC1: 'Control environment',
  CC2: 'Communication and information',
  CC3: 'Risk assessment',
  CC4: 'Monitoring of controls',
  CC5: 'Control activities',
  CC6: 'Logical and physical access controls',
  CC7: 'System operations',
  CC8: 'Change management',
  CC9: 'Risk mitigation',
  A1: 'Availability',
  C1: 'Confidentiality',
  PI1: 'Processing integrity',
  P1: 'Privacy'
};

// --- Requirement titles -------------------------------------------------------------------------

const PCI_TITLES: Record<string, string> = {
  '1.1.1': 'Approve and test all network connection and firewall changes',
  '1.3.4': 'Block unauthorised outbound traffic from the cardholder data environment',
  '1.4': 'Personal firewall software on portable devices',
  '2.2': 'Configuration standards for all system components',
  '2.2.2': 'Enable only necessary services, protocols and daemons',
  '2.2.3': 'Extra security for required insecure services',
  '2.2.4': 'Configure system security parameters to prevent misuse',
  '2.2.5': 'Remove unnecessary functionality',
  '2.6': 'Shared hosting providers must protect each hosted environment',
  '4.1': 'Strong cryptography for cardholder data in transit',
  '5.1': 'Anti-virus on all systems commonly affected by malware',
  '5.2': 'Keep anti-virus current and generate audit logs',
  '6.2': 'Install vendor security patches for known vulnerabilities',
  '6.5': 'Address common coding vulnerabilities',
  '6.5.1': 'Injection flaws',
  '6.5.8': 'Improper access control',
  '6.6': 'Protect public-facing web applications',
  '7.1': 'Limit access to those whose job requires it',
  '8.1.2': 'Control addition, deletion and change of user IDs',
  '8.1.4': 'Remove or disable inactive accounts within 90 days',
  '8.1.5': 'Manage third-party remote access accounts',
  '8.1.6': 'Lock out a user ID after repeated failed attempts',
  '8.1.8': 'Re-authenticate idle sessions after 15 minutes',
  '8.2.4': 'Change user passwords at least every 90 days',
  '8.3': 'Multi-factor authentication for administrative access',
  '8.5': 'No group, shared or generic accounts',
  '8.7': 'Restrict access to databases holding cardholder data',
  '10.1': 'Audit trails linking access to each individual user',
  '10.2.1': 'Log all individual access to cardholder data',
  '10.2.2': 'Log all actions by root or administrative users',
  '10.2.3': 'Log access to audit trails',
  '10.2.4': 'Log invalid logical access attempts',
  '10.2.5': 'Log use of and changes to authentication mechanisms',
  '10.2.6': 'Log starting, stopping and pausing of audit logs',
  '10.2.7': 'Log creation and deletion of system-level objects',
  '10.4': 'Synchronise clocks on all critical systems',
  '10.5.2': 'Protect audit trail files from modification',
  '10.5.5': 'File integrity monitoring on log files',
  '10.6': 'Review logs and security events for all components',
  '10.6.1': 'Review security events of critical systems daily',
  '11.4': 'Intrusion detection and prevention',
  '11.5': 'Change detection on critical files'
};

const GDPR_TITLES: Record<string, string> = {
  'II_5.1.f': 'Integrity and confidentiality of personal data',
  'III_14.2.c': 'Information to provide when data is not collected from the subject',
  'IV_30.1.g': 'Record the technical and organisational security measures',
  'IV_32.2': 'Security of processing — assess the risks of a breach',
  'IV_35.7.d': 'Data protection impact assessment — measures addressing the risks'
};

const HIPAA_TITLES: Record<string, string> = {
  '164.312.a.1': 'Access control',
  '164.312.a.2.I': 'Unique user identification',
  '164.312.a.2.IV': 'Encryption and decryption',
  '164.312.b': 'Audit controls',
  '164.312.c.1': 'Integrity of electronic protected health information',
  '164.312.c.2': 'Authenticate that health information was not altered',
  '164.312.d': 'Person or entity authentication',
  '164.312.e.1': 'Transmission security',
  '164.312.e.2.I': 'Integrity controls in transit',
  '164.312.e.2.II': 'Encryption in transit'
};

const NIST_TITLES: Record<string, string> = {
  'AC.2': 'Account management',
  'AC.6': 'Least privilege',
  'AC.7': 'Unsuccessful logon attempts',
  'AC.12': 'Session termination',
  'AC.17': 'Remote access',
  'AU.6': 'Audit record review, analysis and reporting',
  'AU.9': 'Protection of audit information',
  'AU.12': 'Audit record generation',
  'AU.14': 'Session audit',
  'CA.3': 'Information exchange',
  'CM.1': 'Configuration management policy',
  'CM.3': 'Configuration change control',
  'CM.5': 'Access restrictions for change',
  'CM.6': 'Configuration settings',
  'CM.7': 'Least functionality',
  'CP.9': 'System backup',
  'IA.4': 'Identifier management',
  'IA.5': 'Authenticator management',
  'IR.4': 'Incident handling',
  'IR.5': 'Incident monitoring',
  'IR.6': 'Incident reporting',
  'MA.4': 'Non-local maintenance',
  'RA.5': 'Vulnerability monitoring and scanning',
  'SA.11': 'Developer testing and evaluation',
  'SC.5': 'Denial-of-service protection',
  'SC.7': 'Boundary protection',
  'SC.8': 'Transmission confidentiality and integrity',
  'SI.2': 'Flaw remediation',
  'SI.3': 'Malicious code protection',
  'SI.4': 'System monitoring',
  'SI.7': 'Software, firmware and information integrity'
};

const TSC_TITLES: Record<string, string> = {
  'CC6.1': 'Logical access security over protected information assets',
  'CC6.2': 'Register and authorise users before granting access',
  'CC6.3': 'Add, change and remove access based on roles',
  'CC6.6': 'Protect against threats from outside the system boundary',
  'CC6.7': 'Restrict movement of information to authorised users',
  'CC6.8': 'Prevent or detect unauthorised or malicious software',
  'CC7.1': 'Detect changes to configuration that introduce vulnerabilities',
  'CC7.2': 'Monitor the system for anomalies and security events',
  'CC7.3': 'Evaluate security events and decide whether they are incidents',
  'CC7.4': 'Respond to identified security incidents',
  'CC8.1': 'Authorise, design, test and approve changes',
  'A1.1': 'Capacity management',
  'A1.2': 'Backup, recovery and environmental protection',
  'PI1.4': 'Processing is complete, accurate and timely'
};

const TITLES: Record<FrameworkKey, Record<string, string>> = { pci_dss: PCI_TITLES, gdpr: GDPR_TITLES, hipaa: HIPAA_TITLES, nist_800_53: NIST_TITLES, tsc: TSC_TITLES };
const SECTIONS: Record<FrameworkKey, Record<string, string>> = { pci_dss: PCI_SECTIONS, gdpr: GDPR_SECTIONS, hipaa: HIPAA_SECTIONS, nist_800_53: NIST_SECTIONS, tsc: TSC_SECTIONS };

/** The chapter / family a requirement belongs to, e.g. "10.6.1" → "10", "SI.4" → "SI". */
export function sectionOf(framework: FrameworkKey, requirement: string): string {
  if (framework === 'pci_dss') return requirement.split('.')[0];
  if (framework === 'gdpr') return requirement.split('_')[0];
  if (framework === 'hipaa') return requirement.split('.').slice(0, 2).join('.');
  if (framework === 'nist_800_53') return requirement.split('.')[0];
  return requirement.match(/^[A-Z]+\d*/)?.[0] ?? requirement;
}

export function sectionTitle(framework: FrameworkKey, section: string): string {
  return SECTIONS[framework][section] ?? `Section ${section}`;
}

/** Readable name of a requirement; falls back to its section so nothing is ever nameless. */
export function requirementTitle(framework: FrameworkKey, requirement: string): string {
  return TITLES[framework][requirement] ?? sectionTitle(framework, sectionOf(framework, requirement));
}

/** Whether we have a real title, as opposed to the section fallback. */
export const hasTitle = (framework: FrameworkKey, requirement: string) => Boolean(TITLES[framework][requirement]);
