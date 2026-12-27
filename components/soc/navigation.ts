import type { LucideIcon } from 'lucide-react';
import {
  Activity,
  Archive,
  BarChart3,
  BellOff,
  Brain,
  Bug,
  Bell,
  ClipboardList,
  Crosshair,
  FileClock,
  FileSearch,
  FolderTree,
  Gauge,
  Inbox,
  Layers3,
  LifeBuoy,
  SlidersHorizontal,
  Network,
  Newspaper,
  Radar,
  ScrollText,
  ShieldCheck,
  Users,
  Shield,
  Siren,
  FolderArchive,
  Swords,
  Target,
  UserCog,
  HeartPulse
} from 'lucide-react';

export type SocNavItem = {
  label: string;
  href: string;
  description?: string;
  icon: LucideIcon;
  exact?: boolean;
};

export type SocNavGroup = {
  label: string;
  items: SocNavItem[];
};

export const SOC_NAV_GROUPS: SocNavGroup[] = [
  {
    label: 'Overview',
    items: [
      { label: 'Overview', href: '/', description: 'SOC command center', icon: Gauge, exact: true },
      { label: 'SOC Analysts', href: '/analyst', description: 'Shift handover and triage metrics', icon: Users, exact: true },
      // Hidden from roles that cannot read incidents: nothing can ever be assigned to them, so the
      // page would stay empty for good. The sidebar reads the module from the href.
      { label: 'My Work', href: '/inbox', description: 'Incidents assigned to you and your notifications', icon: Inbox }
    ]
  },
  {
    label: 'Monitoring',
    items: [
      { label: 'All Logs', href: '/logs', description: 'Event explorer', icon: FileSearch }
    ]
  },
  {
    label: 'Investigation',
    items: [
      { label: 'Threat Hunting', href: '/threat-hunting', description: 'Analyst search workspace', icon: Radar },
      { label: 'Investigations', href: '/investigations', description: 'Cases and pivots', icon: ClipboardList },
      { label: 'Network Analysis', href: '/network', description: 'Source and destination pivots', icon: Network },
      { label: 'Agents', href: '/agents', description: 'Endpoint visibility', icon: Activity }
    ]
  },
  {
    label: 'Security Detection',
    items: [
      { label: 'Vulnerability Detection', href: '/vulnerabilities', description: 'Exposure tracking', icon: Shield },
      { label: 'Malware Detection', href: '/malware', description: 'Suspicious files and processes', icon: Bug },
      { label: 'File Integrity Monitoring', href: '/fim', description: 'File changes and alerts', icon: FolderTree },
      { label: 'Attack Types', href: '/attacks', description: 'Brute force, RCE, injection \u2014 how much of each', icon: Crosshair },
      { label: 'MITRE ATT&CK', href: '/mitre', description: 'Technique mapping', icon: Swords }
    ]
  },
  {
    label: 'Intelligence',
    items: [
      { label: 'Threat Intelligence', href: '/threat-intelligence', description: 'IOC and enrichment views', icon: Brain },
      { label: 'Daily Advisories', href: '/advisories', description: "Newly exploited CVEs, fresh advisories and what of it is ours", icon: Newspaper }
    ]
  },
  {
    label: 'Response',
    items: [
      { label: 'Incidents', href: '/incidents', description: 'Case management', icon: LifeBuoy },
      { label: 'Response Actions', href: '/response', description: 'Containment and remediation', icon: Target },
      { label: 'Notifications', href: '/notifications', description: 'Alert forwarding and integrations', icon: Bell }
    ]
  },
  {
    label: 'Analysis',
    items: [
      { label: 'Rule Activity', href: '/analysis/rules', description: 'What is firing, and how much', icon: BarChart3 },
      { label: 'Noise Analysis', href: '/analysis/noise', description: 'Suppression candidates', icon: BellOff },
      { label: 'Ruleset', href: '/ruleset', description: 'Rules, decoders and the XML behind them', icon: Layers3 }
    ]
  },
  {
    label: 'Compliance',
    items: [
      { label: 'Regulatory Compliance', href: '/compliance', description: 'PCI DSS, GDPR, HIPAA, NIST, SOC 2', icon: ScrollText },
      { label: 'Configuration Assessment', href: '/sca', description: 'CIS benchmarks and hardening gaps', icon: ShieldCheck }
    ]
  },
  {
    label: 'Reporting',
    items: [
      { label: 'Reports', href: '/reports', description: 'Build a SOC report', icon: Archive, exact: true },
      { label: 'Escalate to Senior', href: '/reports/escalations', description: 'Critical activity report', icon: Siren },
      { label: 'Report Archive', href: '/reports/archive', description: 'Saved reports & downloads', icon: FolderArchive },
      { label: 'Report Settings', href: '/reports/settings', description: 'Daily report, email & Discord', icon: SlidersHorizontal }
    ]
  },
  {
    label: 'Administration',
    items: [
      { label: 'Wazuh Management', href: '/management', description: 'Storage, log writing and Discover health', icon: HeartPulse },
      { label: 'Users & Roles', href: '/users', description: 'Accounts, roles and access', icon: UserCog },
      { label: 'Audit Trail', href: '/audit', description: 'Who changed what in this dashboard', icon: FileClock }
    ]
  }
];

export const SOC_FLAT_NAV = SOC_NAV_GROUPS.flatMap((group) => group.items);
