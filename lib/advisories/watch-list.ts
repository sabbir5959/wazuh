// The products this SOC is asked to watch. Client-safe: the page imports it too, so it must not
// pull in anything that touches the indexer.

/**
 * Always treated as part of the estate, whether or not a decoder or an agent proves it. These are
 * the products this SOC is asked to watch; their advisories must never be filtered off the page
 * because nothing happened to log that day.
 */
export const ALWAYS_WATCHED: Array<{ label: string; keywords: string[]; prose: string[]; search: string }> = [
  { label: 'Wazuh', keywords: ['wazuh', 'ossec'], prose: ['wazuh'], search: 'wazuh' },
  { label: 'Grafana', keywords: ['grafana', 'grafana labs', 'loki', 'grafana enterprise'], prose: ['grafana'], search: 'grafana' },
  { label: 'F5 BIG-IP', keywords: ['big-ip', 'bigip', 'f5 networks', 'f5 inc', 'big-ip asm', 'big-ip advanced waf', 'nginx app protect'], prose: ['big-ip', 'bigip', 'f5 networks'], search: 'BIG-IP' },
  { label: 'VMware', keywords: ['vmware', 'esxi', 'vcenter', 'vcenter server', 'vsphere', 'nsx', 'vrealize', 'aria operations', 'broadcom'], prose: ['vmware', 'esxi', 'vcenter', 'vsphere'], search: 'VMware' },
  { label: 'Palo Alto', keywords: ['palo alto', 'palo alto networks', 'pan-os', 'panos', 'globalprotect', 'panorama', 'cortex xdr', 'prisma'], prose: ['palo alto', 'pan-os', 'globalprotect'], search: 'Palo Alto' }
];

/** The watch list by name, for the pages and the job that treat these as never-miss. */
export const WATCHED_LABELS = new Set(ALWAYS_WATCHED.map((product) => product.label));
