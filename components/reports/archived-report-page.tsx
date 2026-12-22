"use client";

import { useState } from 'react';
import Link from 'next/link';
import { useRouter } from 'next/navigation';
import { AlertTriangle, ArrowLeft, Loader2, Mail, Send, Trash2 } from 'lucide-react';
import { PageFrame } from '@/components/soc/page-frame';
import { HelpTip } from '@/components/soc/help-tip';
import { EmptyState } from '@/components/soc/empty-state';
import { useApi } from '@/components/soc/use-api';
import type { ArchiveMeta, ArchiveRecord } from '@/lib/wazuh/report-archive';
import { EscalationFindings, EscalationNoteView } from './escalation-body';
import { ReportActions } from './report-actions';
import { ALL_SECTIONS, ReportBody, useTimezoneFormat } from './reports-page';
import { alertDialog, confirmDialog } from '@/components/soc/confirm-dialog';
import { useCrumb } from '@/components/soc/breadcrumbs';

type Payload = { status: string; message?: string; record: ArchiveRecord; org: { orgName: string; timezone: string }; discordConfigured: boolean };

const KIND_EYEBROW = { daily: 'Daily report', snapshot: 'Saved report', escalation: 'Escalation report' } as const;

export function ArchivedReportPage({ id }: { id: string }) {
  const router = useRouter();
  const { data, initialLoading, error } = useApi<Payload>(`/api/reports/archive/${encodeURIComponent(id)}`, 0);
  const [sent, setSent] = useState<ArchiveMeta['sent'] | null>(null);
  const [deleting, setDeleting] = useState(false);
  const when = useTimezoneFormat(data?.org.timezone ?? 'Asia/Dhaka');
  // The report's own title in the trail, so the way back to the archive is one click and named.
  useCrumb(data?.record.title);

  if (error) return <EmptyState title="Report not found" description={error} />;
  if (initialLoading || !data) return <div className="rounded-lg border border-white/10 bg-white/[0.03] p-6 text-sm text-slate-400">Loading report…</div>;

  const { record, org } = data;
  const history = sent ?? record.sent ?? [];
  // A day finished by hand is never emailed automatically, so the one reminder to send it sits here,
  // and goes away as soon as it has gone out.
  const awaitingSend = record.kind === 'daily' && record.trigger === 'manual' && !history.some((entry) => entry.channel === 'email');

  const remove = async () => {
    if (!(await confirmDialog({ title: 'Delete this report?', message: <><span className="text-slate-200">{record.title}</span> is removed from the archive. This cannot be undone.</>, confirmLabel: 'Delete report', tone: 'danger' }))) return;
    setDeleting(true);
    const response = await fetch(`/api/reports/archive/${record.id}`, { method: 'DELETE' }).catch(() => null);
    if (response?.ok) router.push('/reports/archive');
    else {
      setDeleting(false);
      void alertDialog({ title: 'Could not delete the report', message: 'Please try again.', tone: 'danger' });
    }
  };

  return (
    <PageFrame
      eyebrow={KIND_EYEBROW[record.kind]}
      title={record.title}
      actions={
        <div className="flex gap-2">
          <Link href="/reports/archive" className="inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-sm text-slate-200 hover:bg-white/[0.08]"><ArrowLeft className="h-4 w-4" />Archive</Link>
          <button type="button" onClick={() => void remove()} disabled={deleting} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-3 py-1.5 text-sm text-slate-400 hover:border-red-500/30 hover:text-red-300 disabled:opacity-50">
            {deleting ? <Loader2 className="h-4 w-4 animate-spin" /> : <Trash2 className="h-4 w-4" />}Delete
          </button>
        </div>
      }
    >
      {/* The period and the author are the record's own facts, so they stay on the page. */}
      <p className="text-sm text-slate-400">
        {when(record.window.start)} → {when(record.window.end)} ({org.timezone}) · created {when(record.createdAt)} by{' '}
        {record.trigger === 'scheduled' ? 'the daily schedule' : record.createdBy}
        <HelpTip text="The numbers in this report are frozen as of the moment it was created." className="ml-1.5" />
      </p>

      {awaitingSend ? (
        <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
          <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
          <span>You finished this day early, so it will not be emailed on its own. Read it through, then press <span className="font-medium">Email to senior</span> below.</span>
        </div>
      ) : null}

      <section className="rounded-lg border border-white/10 bg-surface/90 p-4 shadow-panel">
        <ReportActions record={record} org={org} discordConfigured={data.discordConfigured} onSent={(item) => setSent(item.sent)} />
        {history.length ? (
          <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 border-t border-white/10 pt-3 text-xs text-slate-500">
            {history.map((entry) => (
              <span key={entry.at} className="inline-flex items-center gap-1">
                {entry.channel === 'email' ? <Mail className="h-3 w-3 text-emerald-400" /> : <Send className="h-3 w-3 text-emerald-400" />}
                {entry.channel === 'email' ? `Emailed to ${(entry.to ?? []).join(', ')}` : 'Discord'} · {when(entry.at)} · {entry.by}
              </span>
            ))}
          </div>
        ) : null}
      </section>

      {record.kind === 'escalation' ? (
        <>
          <EscalationNoteView note={record.note} />
          <EscalationFindings data={record.escalation} timezone={org.timezone} />
        </>
      ) : (
        <ReportBody report={record.report} show={ALL_SECTIONS} org={org} title={record.title} preparedBy={record.createdBy} />
      )}
    </PageFrame>
  );
}
