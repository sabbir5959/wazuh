import type { LucideIcon } from 'lucide-react';
import {
  Activity,
  Archive,
  BarChart3,
  Brain,
  Bug,
  Bell,
  ClipboardList,
  FileSearch,
  FolderTree,
  Gauge,
  Layers3,
  LifeBuoy,
  SlidersHorizontal,
  Network,
  Radar,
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
      { label: 'SOC Analysts', href: '/analyst', description: 'Shift handover and triage metrics', icon: Users, exact: true }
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
      { label: 'MITRE ATT&CK', href: '/mitre', description: 'Technique mapping', icon: Swords }
    ]
  },
  {
    label: 'Intelligence',
    items: [
      { label: 'Threat Intelligence', href: '/threat-intelligence', description: 'IOC and enrichment views', icon: Brain }
    ]
  },
  {
    label: 'Response',
    items: [
      { label: 'Incidents', href: '/incidents', description: 'Case management', icon: LifeBuoy },
      { label: 'Response Actions', href: '/response', description: 'Containment and remediation', icon: Target },
      { label: 'Notifications', href: '/notifications', description: 'Discord alert delivery', icon: Bell }
    ]
  },
  {
    label: 'Analysis',
    items: [
      { label: 'Rules', href: '/analysis/rules', description: 'Rule health and tuning', icon: Layers3 },
      { label: 'Noise Analysis', href: '/analysis/noise', description: 'Suppression candidates', icon: BarChart3 }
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
      { label: 'Users & Roles', href: '/users', description: 'Accounts, roles and access', icon: UserCog }
    ]
  }
];

export const SOC_FLAT_NAV = SOC_NAV_GROUPS.flatMap((group) => group.items);
