import type { SeverityFilter, SeverityLabel } from './types';

export const SEVERITY_LEVELS: Record<SeverityLabel, number[]> = {
  critical: [12, 13, 14, 15],
  high: [8, 9, 10, 11],
  medium: [4, 5, 6, 7],
  low: [0, 1, 2, 3]
};

export const SEVERITY_LABELS: SeverityLabel[] = ['critical', 'high', 'medium', 'low'];

export function severityLabelFromLevel(level: number | null | undefined): SeverityLabel {
  if (level == null || Number.isNaN(level)) {
    return 'low';
  }

  if (level >= 12) {
    return 'critical';
  }

  if (level >= 8) {
    return 'high';
  }

  if (level >= 4) {
    return 'medium';
  }

  return 'low';
}

export function severityLevelsForFilter(filter: SeverityFilter): number[] {
  if (filter === 'all') {
    return SEVERITY_LABELS.flatMap((label) => SEVERITY_LEVELS[label]);
  }

  return SEVERITY_LEVELS[filter];
}

export function severityLabelTitle(label: SeverityLabel | string | null | undefined): string {
  const normalized = typeof label === 'string' && label.trim().length > 0 ? label.trim() : '';
  if (!normalized) {
    return 'N/A';
  }

  return normalized.charAt(0).toUpperCase() + normalized.slice(1);
}
