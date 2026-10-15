import type { AlertRow } from './types';

// Triage score: severity first, then recency, then how many pivotable indicators the alert carries.
export function alertPriority(row: AlertRow, nowMs = Date.now()) {
  const severityBase = row.severity === 'critical' ? 5 : row.severity === 'high' ? 4 : row.severity === 'medium' ? 2 : 1;
  const ageHours = Math.max(0.1, (nowMs - new Date(row.time).getTime()) / 3_600_000);
  const recencyWeight = Math.max(0, 3 - ageHours / 8);
  const indicators = [row.sourceIp, row.destinationIp, row.userName, row.command, row.processName, row.fileHash, row.domain]
    .filter((value) => value && value !== 'N/A').length;
  return Number((severityBase + recencyWeight + Math.min(indicators, 4) * 0.5).toFixed(1));
}

export function timeAgo(value: string, nowMs = Date.now()) {
  const diff = nowMs - new Date(value).getTime();
  if (!Number.isFinite(diff)) return 'N/A';
  const minutes = Math.floor(diff / 60_000);
  if (minutes < 1) return 'just now';
  if (minutes < 60) return `${minutes}m ago`;
  const hours = Math.floor(minutes / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}
