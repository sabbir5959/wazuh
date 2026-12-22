import type { Report } from './report';

// Which parts of a report are worth printing. Kept apart from report.ts so a client component can
// import it without pulling the Indexer and incident store into the browser bundle.

export const REPORT_SECTIONS = ['summary', 'alerts', 'rules', 'agents', 'sources', 'mitre', 'incidents', 'vulnerabilities', 'fim', 'noise'] as const;
export type ReportSection = (typeof REPORT_SECTIONS)[number];
export const SECTION_LABELS: Record<ReportSection, string> = {
  summary: 'Executive summary',
  alerts: 'Alert trend',
  rules: 'Rules',
  agents: 'Agents',
  sources: 'Source IPs',
  mitre: 'MITRE ATT&CK',
  incidents: 'Incidents',
  vulnerabilities: 'Vulnerabilities',
  fim: 'File integrity monitoring',
  noise: 'Noise'
};

/**
 * Whether a section has anything to say. A reader cannot tell "nothing happened" from "this is
 * broken" when a section is a row of zeros, so empty ones are left out of the report entirely.
 * A section that failed to load is NOT empty: the error is reported, never quietly dropped.
 */
export function sectionHasContent(report: Report, section: ReportSection): boolean {
  const alerts = report.alerts.ok ? report.alerts.data : null;
  switch (section) {
    case 'sources':
      return !alerts || alerts.topSources.length > 0;
    case 'mitre':
      return !alerts || alerts.tactics.length > 0 || alerts.techniques.length > 0;
    case 'fim':
      return !alerts || alerts.fim.total > 0;
    case 'incidents':
      return !report.incidents.ok || report.incidents.data.created > 0 || report.incidents.data.closed > 0 || report.incidents.data.openNow > 0;
    case 'vulnerabilities':
      return !report.vulnerabilities.ok || report.vulnerabilities.data.total > 0;
    case 'noise':
      return !report.noise.ok || report.noise.data.candidates.length > 0;
    default:
      // Summary, alert trend, rules and agents are the backbone of every report.
      return true;
  }
}

/** The names of the asked-for sections that were left out, for the one line that says so. */
export function skippedSections(report: Report, show: Iterable<ReportSection> = REPORT_SECTIONS) {
  return [...show].filter((section) => !sectionHasContent(report, section)).map((section) => SECTION_LABELS[section]);
}
