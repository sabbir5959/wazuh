// What this deployment actually runs, worked out from what Wazuh already knows.
//
// The page is only worth opening if it answers "does this one matter to us", and that needs a
// picture of the estate. Two sources, because neither is enough alone:
//
//   Packages and operating systems come from the vulnerability index. Precise, but it only covers
//   machines with a Wazuh agent on them.
//
//   Appliances come from which decoders have produced alerts. The firewalls, the load balancer and
//   the mail relay have no agent and never appear in the vulnerability index, so a critical CVE in
//   one of them would otherwise be invisible here — which is exactly backwards, since they are the
//   devices facing the internet.
//
// Nothing here is configured by hand. Plug in a new appliance and its decoder shows up in the
// alerts; its vendor then starts counting as relevant without anyone editing a list.

import { requestIndexer } from '@/lib/wazuh/indexer-client';
import { alertsSearchPath, vulnerabilitiesSearchPath } from '@/lib/wazuh/indices';
import { ALWAYS_WATCHED } from './watch-list';

export type EstateProfile = {
  /** Normalised package base names, e.g. "openssl", "linux kernel". */
  packages: string[];
  /** Distributions in use, e.g. "ubuntu", "rocky linux". */
  platforms: string[];
  /** Appliances and services that log here, with the words an advisory would call them. */
  products: Array<{ label: string; keywords: string[]; prose: string[] }>;
  hosts: number;
  builtAt: string;
};

/**
 * Decoder name to the vendor wording an advisory uses. Curated, because there is no way to derive
 * "f5-bigip-cef" means "F5 BIG-IP" from the string itself, and a wrong guess here either hides a
 * real advisory or floods the page with someone else's.
 *
 * Keywords are matched against CISA's structured vendor and product fields first, where they are
 * reliable. Short or ambiguous words are deliberately absent: "ssh" alone would match half of NVD,
 * so only "openssh" is listed.
 */
const PRODUCT_BY_DECODER: Record<string, { label: string; keywords: string[]; prose: string[] }> = {
  paloalto: { label: 'Palo Alto', keywords: ['palo alto', 'pan-os', 'panos', 'globalprotect', 'panorama'], prose: ['palo alto', 'pan-os', 'globalprotect'] },
  'cisco-ftd': { label: 'Cisco Firepower', keywords: ['firepower', 'firepower threat defense', 'adaptive security appliance'], prose: ['firepower', 'adaptive security appliance'] },
  'cisco-asa': { label: 'Cisco ASA', keywords: ['adaptive security appliance', 'cisco asa'], prose: ['adaptive security appliance'] },
  'f5-bigip-cef': { label: 'F5 BIG-IP', keywords: ['big-ip', 'bigip', 'f5 networks'], prose: ['big-ip', 'bigip', 'f5 networks'] },
  'f5-bigip': { label: 'F5 BIG-IP', keywords: ['big-ip', 'bigip', 'f5 networks'], prose: ['big-ip', 'bigip', 'f5 networks'] },
  docker: { label: 'Docker', keywords: ['docker', 'containerd', 'runc', 'moby'], prose: ['containerd', 'docker engine'] },
  sshd: { label: 'OpenSSH', keywords: ['openssh'], prose: ['openssh'] },
  postfix: { label: 'Postfix', keywords: ['postfix'], prose: ['postfix'] },
  systemd: { label: 'systemd', keywords: ['systemd'], prose: ['systemd'] },
  ossec: { label: 'Wazuh', keywords: ['wazuh', 'ossec'], prose: ['wazuh'] },
  nginx: { label: 'nginx', keywords: ['nginx'], prose: [] },
  apache: { label: 'Apache httpd', keywords: ['apache http server', 'httpd'], prose: ['apache http server'] },
  mysql: { label: 'MySQL', keywords: ['mysql'], prose: [] },
  postgresql: { label: 'PostgreSQL', keywords: ['postgresql'], prose: ['postgresql'] },
  mongodb: { label: 'MongoDB', keywords: ['mongodb'], prose: ['mongodb'] },
  redis: { label: 'Redis', keywords: ['redis'], prose: [] },
  fortigate: { label: 'Fortinet', keywords: ['fortinet', 'fortios', 'fortigate'], prose: ['fortinet', 'fortios', 'fortigate'] },
  sophos: { label: 'Sophos', keywords: ['sophos'], prose: ['sophos'] },
  netscaler: { label: 'Citrix NetScaler', keywords: ['netscaler', 'citrix'], prose: ['netscaler'] },
  junos: { label: 'Juniper', keywords: ['junos', 'juniper'], prose: ['junos'] },
  pfsense: { label: 'pfSense', keywords: ['pfsense'], prose: ['pfsense'] },
  'msexchange-log': { label: 'Microsoft Exchange', keywords: ['exchange server'], prose: ['exchange server'] },
  windows: { label: 'Windows', keywords: ['windows'], prose: [] },
  gitlab: { label: 'GitLab', keywords: ['gitlab'], prose: ['gitlab'] },
  jenkins: { label: 'Jenkins', keywords: ['jenkins'], prose: ['jenkins'] }
};

// `keywords` are matched against structured vendor and product fields, where the word is the
// software's actual name. `prose` is the much shorter list safe to find in an English sentence:
// "bigip" in a paragraph means BIG-IP, but "docker" or "redis" usually means the advisory is about
// something that merely runs alongside them.

const PLATFORM_KEYWORDS: Record<string, string[]> = {
  ubuntu: ['ubuntu', 'canonical'],
  'rocky linux': ['rocky linux', 'red hat enterprise linux', 'rhel', 'centos'],
  debian: ['debian'],
  'red hat': ['red hat enterprise linux', 'rhel'],
  centos: ['centos'],
  'amazon linux': ['amazon linux'],
  'suse': ['suse', 'sles'],
  alpine: ['alpine linux']
};

// Package names too generic to match on: they appear in advisories about software nobody here runs.
const TOO_GENERIC = new Set([
  'kernel', 'kernel-core', 'kernel-modules', 'kernel-modules-core', 'kernel-tools', 'kernel-tools-libs',
  'base', 'core', 'common', 'tools', 'libs', 'util', 'utils', 'data', 'doc', 'docs', 'man', 'locales',
  'perl', 'shell', 'file', 'make', 'time', 'less', 'mount', 'login', 'passwd', 'info', 'tar', 'gzip'
]);

/**
 * Turns a distribution's package name into the name an advisory would use. `linux-image-6.8.0-110-generic`
 * and `kernel-core` are both the Linux kernel; `libcurl4t64` and `curl` are both curl. Without this
 * the estate looks like four hundred unrelated things and matches almost nothing.
 */
export function normalisePackage(raw: string): string | null {
  let name = raw.toLowerCase().trim();
  if (/^linux-(image|headers|modules|tools)/.test(name) || /^kernel(-|$)/.test(name)) return 'linux kernel';

  name = name
    .replace(/^lib/, '')
    .replace(/[\d._]+$/, '')
    .replace(/(t64|gnutls|-dev|-devel|-common|-core|-libs|-lib|-bin|-data|-doc|-utils|-tools|-client|-clients|-server|-minimal|-standard|-extra|-config|-locales|-langpacks|-filesystem|-enhanced|-gconv|-all)$/g, '')
    .replace(/\d+$/, '')
    .replace(/-+$/, '')
    .trim();

  if (name.length < 4 || TOO_GENERIC.has(name)) return null;
  return name;
}

/** Longest first, so "openssh-server" wins over "openssh" when both would match. */
const byLength = (a: string, b: string) => b.length - a.length;

export async function buildEstateProfile(): Promise<EstateProfile> {
  const [vuln, alerts] = await Promise.all([
    requestIndexer<{ aggregations?: any }>(vulnerabilitiesSearchPath(), {
      size: 0,
      aggs: {
        pkg: { terms: { field: 'package.name', size: 500 } },
        os: { terms: { field: 'host.os.name', size: 20 } },
        hosts: { cardinality: { field: 'agent.name' } }
      }
    }),
    requestIndexer<{ aggregations?: any }>(alertsSearchPath(), {
      size: 0,
      query: { range: { '@timestamp': { gte: 'now-30d' } } },
      aggs: { dec: { terms: { field: 'decoder.name', size: 60 } } }
    })
  ]);

  const packages = new Set<string>();
  for (const bucket of vuln.aggregations?.pkg?.buckets ?? []) {
    const name = normalisePackage(String(bucket.key));
    if (name) packages.add(name);
  }

  const platforms = new Set<string>();
  for (const bucket of vuln.aggregations?.os?.buckets ?? []) {
    const name = String(bucket.key).toLowerCase();
    for (const key of Object.keys(PLATFORM_KEYWORDS)) if (name.includes(key.split(' ')[0])) platforms.add(key);
  }
  // Every one of these distributions ships the kernel, and kernel CVEs are the bulk of what lands
  // on these hosts, so it counts as something we run even if no package name said so.
  if (platforms.size) packages.add('linux kernel');

  const products = new Map<string, { label: string; keywords: string[]; prose: string[] }>();
  for (const product of ALWAYS_WATCHED) products.set(product.label, product);
  for (const bucket of alerts.aggregations?.dec?.buckets ?? []) {
    const decoder = String(bucket.key).toLowerCase();
    for (const [key, product] of Object.entries(PRODUCT_BY_DECODER)) {
      if (decoder === key || decoder.startsWith(`${key}-`) || decoder.startsWith(`${key}_`)) products.set(product.label, product);
    }
  }

  return {
    packages: [...packages].sort(byLength),
    platforms: [...platforms],
    products: [...products.values()],
    hosts: vuln.aggregations?.hosts?.value ?? 0,
    builtAt: new Date().toISOString()
  };
}

// --- Matching ---------------------------------------------------------------------------------------

export type Relevance = { label: string; detail: string };

const wordBoundary = (haystack: string, needle: string) => {
  const at = haystack.indexOf(needle);
  if (at < 0) return false;
  const before = at === 0 ? ' ' : haystack[at - 1];
  const after = at + needle.length >= haystack.length ? ' ' : haystack[at + needle.length];
  return !/[a-z0-9]/.test(before) && !/[a-z0-9]/.test(after);
};

/**
 * Does this advisory concern something we run?
 *
 * Only structured vendor and product names are matched: CISA's own fields, and the vendor/product
 * pairs NVD records in a CVE's CPE configuration. The advisory's English summary is deliberately
 * not searched. It was, briefly, and the result was a page full of unrelated PyPI packages caught
 * by the word "python" — a match has to mean "the advisory is about this software", not "the
 * advisory mentions this word".
 *
 * Returns null when nothing matched, which is how a CVE gets filtered off the page.
 */
export function relevanceOf(
  input: {
    vendor?: string | null;
    product?: string | null;
    affects?: Array<{ vendor: string; product: string }>;
    summary?: string | null;
  },
  profile: EstateProfile
): Relevance | null {
  const candidates: string[] = [];
  const stated = `${input.vendor ?? ''} ${input.product ?? ''}`.toLowerCase().trim();
  if (stated) candidates.push(stated);
  for (const pair of input.affects ?? []) candidates.push(`${pair.vendor} ${pair.product}`.toLowerCase());

  for (const text of candidates) {
    for (const product of profile.products) {
      for (const keyword of product.keywords) {
        if (wordBoundary(text, keyword)) return { label: product.label, detail: 'you run this' };
      }
    }
  }

  for (const text of candidates) {
    for (const platform of profile.platforms) {
      for (const keyword of PLATFORM_KEYWORDS[platform] ?? []) {
        if (wordBoundary(text, keyword)) return { label: platform, detail: 'your operating system' };
      }
    }
  }

  for (const text of candidates) {
    for (const name of profile.packages) {
      if (wordBoundary(text, name)) return { label: name, detail: 'installed here' };
    }
  }

  // Structured data settles it when there is any. There usually is not: NVD attaches CPE only after
  // it analyses a CVE, which leaves roughly ninety-eight per cent of this week's releases with none
  // at all. Dropping those would quietly hide a fresh critical bug in an appliance we run, so the
  // prose is read as a fallback — but only for appliance and platform names, never for packages.
  //
  // Packages do not need it. Wazuh's own vulnerability detector already states, per host and by CVE
  // id, which of our installed packages are affected; that is authoritative and arrives through the
  // estate match above. Guessing at the same thing from prose only ever added noise — "patch",
  // "archive" and "event" are all real package names here, and all three appear in advisories about
  // entirely unrelated software.
  const summary = (input.summary ?? '').toLowerCase();
  if (!summary) return null;

  for (const product of profile.products) {
    for (const keyword of product.prose) {
      if (wordBoundary(summary, keyword)) return { label: product.label, detail: 'named in the advisory' };
    }
  }
  for (const platform of profile.platforms) {
    for (const keyword of PLATFORM_KEYWORDS[platform] ?? []) {
      if (keyword.length >= 6 && wordBoundary(summary, keyword)) return { label: platform, detail: 'named in the advisory' };
    }
  }

  return null;
}
