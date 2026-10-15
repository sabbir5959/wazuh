// Elasticsearch-style date math ("now-24h", "now/d", ISO dates) resolved in the
// browser's timezone, as OpenSearch Dashboards does before sending a query.

export type TimeUnit = 's' | 'm' | 'h' | 'd' | 'w' | 'M' | 'y';
export type TimeBounds = { from: string; to: string };

export const UNIT_LABELS: Record<TimeUnit, { singular: string; plural: string }> = {
  s: { singular: 'second', plural: 'seconds' },
  m: { singular: 'minute', plural: 'minutes' },
  h: { singular: 'hour', plural: 'hours' },
  d: { singular: 'day', plural: 'days' },
  w: { singular: 'week', plural: 'weeks' },
  M: { singular: 'month', plural: 'months' },
  y: { singular: 'year', plural: 'years' }
};

const RELATIVE_PATTERN = /^now(?:[+-]\d+[smhdwMy])*(?:\/[smhdwMy])?$/;

export function isValidDateExpression(value: string) {
  return RELATIVE_PATTERN.test(value) || (!value.startsWith('now') && Number.isFinite(Date.parse(value)));
}

function add(date: Date, amount: number, unit: TimeUnit) {
  const next = new Date(date);
  switch (unit) {
    case 's': next.setSeconds(next.getSeconds() + amount); break;
    case 'm': next.setMinutes(next.getMinutes() + amount); break;
    case 'h': next.setHours(next.getHours() + amount); break;
    case 'd': next.setDate(next.getDate() + amount); break;
    case 'w': next.setDate(next.getDate() + amount * 7); break;
    case 'M': next.setMonth(next.getMonth() + amount); break;
    case 'y': next.setFullYear(next.getFullYear() + amount); break;
  }
  return next;
}

function startOf(date: Date, unit: TimeUnit) {
  const next = new Date(date);
  switch (unit) {
    case 'y': next.setMonth(0, 1); next.setHours(0, 0, 0, 0); break;
    case 'M': next.setDate(1); next.setHours(0, 0, 0, 0); break;
    case 'w': next.setDate(next.getDate() - ((next.getDay() + 6) % 7)); next.setHours(0, 0, 0, 0); break; // ISO week, Monday
    case 'd': next.setHours(0, 0, 0, 0); break;
    case 'h': next.setMinutes(0, 0, 0); break;
    case 'm': next.setSeconds(0, 0); break;
    case 's': next.setMilliseconds(0); break;
  }
  return next;
}

// roundUp resolves "/d" to the end of the day, used for the upper bound.
export function resolveDate(expression: string, roundUp = false, now = new Date()): Date | null {
  if (!expression.startsWith('now')) {
    const parsed = Date.parse(expression);
    return Number.isFinite(parsed) ? new Date(parsed) : null;
  }
  if (!RELATIVE_PATTERN.test(expression)) return null;

  let date = new Date(now);
  for (const match of expression.slice(3).matchAll(/([+-])(\d+)([smhdwMy])|\/([smhdwMy])/g)) {
    if (match[4]) {
      const unit = match[4] as TimeUnit;
      date = startOf(date, unit);
      if (roundUp) date = new Date(add(date, 1, unit).getTime() - 1);
    } else {
      date = add(date, Number(match[2]) * (match[1] === '-' ? -1 : 1), match[3] as TimeUnit);
    }
  }
  return date;
}

export function resolveBounds(bounds: TimeBounds, now = new Date()) {
  const from = resolveDate(bounds.from, false, now);
  const to = resolveDate(bounds.to, true, now);
  if (!from || !to || from > to) return null;
  return { from, to };
}

export const COMMONLY_USED: Array<TimeBounds & { label: string }> = [
  { label: 'Today', from: 'now/d', to: 'now/d' },
  { label: 'This week', from: 'now/w', to: 'now/w' },
  { label: 'Last 15 minutes', from: 'now-15m', to: 'now' },
  { label: 'Last 30 minutes', from: 'now-30m', to: 'now' },
  { label: 'Last 1 hour', from: 'now-1h', to: 'now' },
  { label: 'Last 24 hours', from: 'now-24h', to: 'now' },
  { label: 'Last 7 days', from: 'now-7d', to: 'now' },
  { label: 'Last 30 days', from: 'now-30d', to: 'now' },
  { label: 'Last 90 days', from: 'now-90d', to: 'now' },
  { label: 'Last 1 year', from: 'now-1y', to: 'now' }
];

export function formatAbsolute(date: Date) {
  const day = date.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' });
  const time = date.toLocaleTimeString('en-GB', { hour: '2-digit', minute: '2-digit', second: '2-digit' });
  return `${day} @ ${time}.${String(date.getMilliseconds()).padStart(3, '0')}`;
}

function describeExpression(expression: string) {
  if (expression === 'now') return 'now';
  const match = expression.match(/^now([+-])(\d+)([smhdwMy])$/);
  if (match) {
    const amount = Number(match[2]);
    const unit = UNIT_LABELS[match[3] as TimeUnit];
    return `${amount} ${amount === 1 ? unit.singular : unit.plural} ${match[1] === '-' ? 'ago' : 'from now'}`;
  }
  const resolved = resolveDate(expression);
  return resolved ? formatAbsolute(resolved) : expression;
}

// Human label for the picker button, e.g. "Last 24 hours" or two absolute dates.
export function describeRange(bounds: TimeBounds) {
  const common = COMMONLY_USED.find((item) => item.from === bounds.from && item.to === bounds.to);
  if (common) return common.label;
  const last = bounds.to === 'now' && bounds.from.match(/^now-(\d+)([smhdwMy])$/);
  if (last) {
    const amount = Number(last[1]);
    const unit = UNIT_LABELS[last[2] as TimeUnit];
    return `Last ${amount} ${amount === 1 ? unit.singular : unit.plural}`;
  }
  return `${describeExpression(bounds.from)} → ${describeExpression(bounds.to)}`;
}
