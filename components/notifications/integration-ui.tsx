import { Mail, MessageSquare, Send, Server, Siren, Slack, Users, Webhook, Workflow, type LucideIcon } from 'lucide-react';
import type { IntegrationDef, PublicConnection } from '@/lib/wazuh/integration-catalog';

// The look shared by the connection cards, the "add" picker and the configure panel.

export const ICONS: Record<IntegrationDef['icon'], LucideIcon> = {
  slack: Slack,
  pagerduty: Siren,
  shuffle: Workflow,
  discord: MessageSquare,
  teams: Users,
  telegram: Send,
  webhook: Webhook,
  email: Mail,
  syslog: Server
};

export const TONES: Record<IntegrationDef['tone'], string> = {
  brand: 'border-brand-500/30 bg-brand-500/10 text-brand-300',
  blue: 'border-blue-500/30 bg-blue-500/10 text-blue-300',
  sky: 'border-sky-500/30 bg-sky-500/10 text-sky-300',
  red: 'border-red-500/30 bg-red-500/10 text-red-300',
  yellow: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300',
  slate: 'border-white/15 bg-white/[0.06] text-slate-300'
};

export const FIELD =
  'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40 disabled:opacity-60';
export const PRIMARY_BUTTON =
  'inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2.5 text-sm font-medium text-[#04141b] hover:bg-brand-600 disabled:opacity-60';
export const GHOST_BUTTON =
  'inline-flex items-center gap-2 rounded-md border border-white/10 bg-white/[0.04] px-4 py-2.5 text-sm text-slate-200 hover:bg-white/[0.08] disabled:opacity-50';

export type Server = { smtp: boolean; indexer: boolean };
export type Status = 'on' | 'off' | 'setup' | 'blocked';

const STATUS_STYLE: Record<Status, { label: string; className: string; dot: string }> = {
  on: { label: 'Delivering', className: 'border-emerald-500/30 bg-emerald-500/10 text-emerald-300', dot: 'bg-emerald-400' },
  off: { label: 'Off', className: 'border-white/10 bg-white/[0.04] text-slate-400', dot: 'bg-slate-500' },
  setup: { label: 'Needs setup', className: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-200', dot: 'bg-yellow-400' },
  blocked: { label: 'Unavailable', className: 'border-yellow-500/30 bg-yellow-500/10 text-yellow-300', dot: 'bg-yellow-400' }
};

export function statusOf(def: IntegrationDef, connection: PublicConnection, server: Server): Status {
  if (def.requiresServer === 'smtp' && !server.smtp) return 'blocked';
  if (connection.blockedBy) return 'setup';
  return connection.enabled ? 'on' : 'off';
}

export function StatusBadge({ status, label }: { status: Status; label?: string }) {
  const style = STATUS_STYLE[status];
  return (
    <span className={`inline-flex shrink-0 items-center gap-1.5 rounded-full border px-2 py-0.5 text-[11px] font-medium ${style.className}`}>
      <span className={`h-1.5 w-1.5 rounded-full ${style.dot}`} />
      {label ?? style.label}
    </span>
  );
}

/** "12 rules · level 3+ · repeats every 30 min", the one-line summary of what a connection sends. */
export function conditionSummary(connection: PublicConnection) {
  const picked = [
    connection.ruleIds.length ? `${connection.ruleIds.length} rule${connection.ruleIds.length === 1 ? '' : 's'}` : '',
    connection.groups.length ? `${connection.groups.length} group${connection.groups.length === 1 ? '' : 's'}` : ''
  ].filter(Boolean);
  const parts = [picked.length ? picked.join(' + ') : 'no rules yet', `level ${connection.minLevel}+`];
  if (connection.mutedRules.length) parts.push(`${connection.mutedRules.length} muted`);
  parts.push(connection.cooldownMinutes < 60 ? `every ${connection.cooldownMinutes} min` : `every ${connection.cooldownMinutes / 60} h`);
  return parts.join(' · ');
}
