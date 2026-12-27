"use client";

import { useEffect, useRef, useState } from 'react';
import { AlertTriangle, Braces, Check, ChevronDown, Copy, Download, ExternalLink, FileCode2, FileSpreadsheet, FileText, Loader2, Mail, Printer, Send, X } from 'lucide-react';
import type { ArchiveMeta, ArchiveRecord } from '@/lib/wazuh/report-archive';
import { reportText } from '@/lib/wazuh/report-text';
import { RecipientInput } from './recipient-input';

// Download, print and forward buttons for one saved report. Email goes out from the server over the
// team mailbox's SMTP with the PDF attached; without SMTP the dialog falls back to the team webmail.

const button = 'inline-flex items-center gap-1.5 rounded-md border border-white/10 bg-white/[0.04] px-3 py-1.5 text-xs text-slate-200 hover:bg-white/[0.08] disabled:opacity-50';

type Format = 'pdf' | 'html' | 'csv' | 'json';

export function downloadUrl(id: string, format: Format, inline = false) {
  return `/api/reports/archive/${id}/download?format=${format}${inline ? '&inline=1' : ''}`;
}

const EXPORTS: Array<{ format: Format; label: string; hint: string; icon: typeof FileText }> = [
  { format: 'pdf', label: 'PDF', hint: 'For email and printing', icon: FileText },
  { format: 'html', label: 'HTML', hint: 'Opens in any browser', icon: FileCode2 },
  { format: 'csv', label: 'CSV', hint: 'Tables for Excel analysis', icon: FileSpreadsheet },
  { format: 'json', label: 'JSON', hint: 'Raw data', icon: Braces }
];

/** "Export" button with a menu of download formats; each item downloads that file. */
export function ExportMenu({ id, compact = false }: { id: string; compact?: boolean }) {
  // Position of the open menu; `fixed` so tables with overflow scrolling cannot clip it.
  const [place, setPlace] = useState<{ top: number; left: number } | null>(null);
  const ref = useRef<HTMLDivElement>(null);
  const open = place !== null;
  const MENU_WIDTH = 240;
  const MENU_HEIGHT = 280;

  const toggle = () => {
    if (open || !ref.current) return setPlace(null);
    const rect = ref.current.getBoundingClientRect();
    const left = compact ? rect.right - MENU_WIDTH : rect.left;
    // Open upwards when there is not enough room below (last rows of a table).
    const top = rect.bottom + 4 + MENU_HEIGHT > window.innerHeight && rect.top - 4 - MENU_HEIGHT > 0 ? rect.top - 4 - MENU_HEIGHT : rect.bottom + 4;
    setPlace({ top, left: Math.max(8, Math.min(left, window.innerWidth - MENU_WIDTH - 8)) });
  };

  useEffect(() => {
    if (!open) return;
    const close = (event: Event) => {
      if (event instanceof KeyboardEvent ? event.key === 'Escape' : event.type !== 'mousedown' || !ref.current?.contains(event.target as Node)) setPlace(null);
    };
    document.addEventListener('mousedown', close);
    document.addEventListener('keydown', close);
    window.addEventListener('resize', close);
    window.addEventListener('scroll', close, true);
    return () => {
      document.removeEventListener('mousedown', close);
      document.removeEventListener('keydown', close);
      window.removeEventListener('resize', close);
      window.removeEventListener('scroll', close, true);
    };
  }, [open]);

  const item = 'flex w-full items-start gap-2.5 px-3 py-2 text-left hover:bg-white/[0.06]';
  return (
    <div ref={ref} className="relative">
      <button
        type="button"
        onClick={toggle}
        aria-haspopup="menu"
        aria-expanded={open}
        title="Export / download"
        className={compact ? 'inline-flex items-center gap-0.5 rounded p-1.5 text-slate-400 hover:bg-white/[0.06] hover:text-white' : 'inline-flex items-center gap-1.5 rounded-md bg-brand-500 px-3 py-1.5 text-xs font-medium text-[#04141b] hover:bg-brand-600'}
      >
        <Download className={compact ? 'h-4 w-4' : 'h-3.5 w-3.5'} />{compact ? null : 'Export / Download'}<ChevronDown className="h-3.5 w-3.5" />
      </button>
      {open ? (
        <div role="menu" style={{ top: place.top, left: place.left, width: MENU_WIDTH }} className="fixed z-50 overflow-hidden rounded-md border border-white/10 bg-surface py-1 text-sm shadow-panel">
          {EXPORTS.map((entry) => (
            <a key={entry.format} role="menuitem" href={downloadUrl(id, entry.format)} onClick={() => setPlace(null)} className={item}>
              <entry.icon className="mt-0.5 h-4 w-4 shrink-0 text-brand-300" />
              <span><span className="block text-slate-100">{entry.label}</span><span className="block text-xs text-slate-500">{entry.hint}</span></span>
            </a>
          ))}
          <div className="my-1 border-t border-white/10" />
          <a role="menuitem" href={downloadUrl(id, 'html', true)} target="_blank" rel="noopener" onClick={() => setPlace(null)} className={item}>
            <Printer className="mt-0.5 h-4 w-4 shrink-0 text-slate-400" />
            <span><span className="block text-slate-100">Print view</span><span className="block text-xs text-slate-500">Opens in a new tab to print</span></span>
          </a>
        </div>
      ) : null}
    </div>
  );
}

export function ReportActions({ record, org, discordConfigured, onSent }: { record: ArchiveRecord; org: { orgName: string; timezone: string }; discordConfigured: boolean; onSent?: (item: Pick<ArchiveMeta, 'sent'>) => void }) {
  const [busy, setBusy] = useState(false);
  const [emailOpen, setEmailOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const [message, setMessage] = useState<{ tone: 'ok' | 'error'; text: string } | null>(null);
  const link = typeof window === 'undefined' ? undefined : `${window.location.origin}/reports/archive/${record.id}`;
  const text = () => reportText(record, org, link);

  const send = async () => {
    setBusy(true);
    setMessage(null);
    try {
      const response = await fetch(`/api/reports/archive/${record.id}/send`, { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      setMessage({ tone: 'ok', text: 'Posted to Discord.' });
      onSent?.(payload.item);
    } catch (reason) {
      setMessage({ tone: 'error', text: reason instanceof Error ? reason.message : 'Could not send' });
    } finally {
      setBusy(false);
    }
  };

  const copy = async () => {
    try {
      await navigator.clipboard.writeText(text());
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setMessage({ tone: 'error', text: 'Clipboard is not available in this browser.' });
    }
  };

  return (
    <div className="space-y-2 print:hidden">
      <div className="flex flex-wrap gap-2">
        <ExportMenu id={record.id} />
        <span className="mx-1 hidden w-px self-stretch bg-white/10 sm:block" />
        <button type="button" onClick={() => setEmailOpen(true)} className={button}>
          <Mail className="h-3.5 w-3.5" />Email to senior
        </button>
        <button type="button" onClick={() => void copy()} className={button}>
          {copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}{copied ? 'Copied' : 'Copy summary'}
        </button>
        <button type="button" onClick={() => void send()} disabled={busy || !discordConfigured} title={discordConfigured ? undefined : 'Set up a Discord webhook on the Notifications page first'} className={button}>
          {busy ? <Loader2 className="h-3.5 w-3.5 animate-spin" /> : <Send className="h-3.5 w-3.5" />}Send to Discord
        </button>
      </div>
      {message ? <div className={`text-xs ${message.tone === 'ok' ? 'text-emerald-300' : 'text-red-300'}`}>{message.text}</div> : null}
      {emailOpen ? (
        <EmailDialog
          record={record}
          onClose={() => setEmailOpen(false)}
          onSent={(updated, to, savedToSent) => {
            setEmailOpen(false);
            setMessage({ tone: 'ok', text: `Email sent to ${to.join(', ')}.${savedToSent ? ' A copy is in your Sent folder.' : ''}` });
            onSent?.(updated);
          }}
        />
      ) : null}
    </div>
  );
}

// --- Email dialog -----------------------------------------------------------------------------

type SentAs = { from: string; replyTo: string | null; mailbox: string; sender: { name: string; email: string } | null };
type Draft = { to: string[]; cc: string[]; subject: string; text: string; webmailUrl: string; sentAs?: SentAs };
type DraftPayload = { smtp: { configured: boolean; from: string }; draft: Draft };

const field = 'mt-1 w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40';
const splitList = (value: string) => value.split(/[\s,;]+/).map((item) => item.trim()).filter(Boolean);

function EmailDialog({ record, onClose, onSent }: { record: ArchiveRecord; onClose: () => void; onSent: (record: Pick<ArchiveMeta, 'sent'>, to: string[], savedToSent: boolean) => void }) {
  const [data, setData] = useState<DraftPayload | null>(null);
  const [loadError, setLoadError] = useState<string | null>(null);
  const [form, setForm] = useState({ to: '', cc: '', subject: '', message: '', pdf: true, csv: false });
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [copied, setCopied] = useState(false);

  useEffect(() => {
    fetch(`/api/reports/archive/${record.id}/email`, { cache: 'no-store' })
      .then(async (response) => {
        const payload = await response.json();
        if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
        setData(payload);
        setForm((current) => ({ ...current, to: payload.draft.to.join(', '), cc: payload.draft.cc.join(', '), subject: payload.draft.subject, message: payload.draft.text }));
      })
      .catch((reason) => setLoadError(reason instanceof Error ? reason.message : 'Could not prepare the email'));
    const onKey = (event: KeyboardEvent) => { if (event.key === 'Escape') onClose(); };
    document.addEventListener('keydown', onKey);
    return () => document.removeEventListener('keydown', onKey);
  }, [record.id]); // eslint-disable-line react-hooks/exhaustive-deps

  const send = async () => {
    setBusy(true);
    setError(null);
    const to = splitList(form.to);
    try {
      const response = await fetch(`/api/reports/archive/${record.id}/email`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ to, cc: splitList(form.cc), subject: form.subject, message: form.message, attach: [form.pdf ? 'pdf' : null, form.csv ? 'csv' : null].filter(Boolean) })
      });
      const payload = await response.json().catch(() => null);
      if (!response.ok) throw new Error(payload?.message || `Request failed (${response.status})`);
      onSent(payload.record, to, Boolean(payload.savedToSent));
    } catch (reason) {
      setError(reason instanceof Error ? reason.message : 'Could not send the email');
      setBusy(false);
    }
  };

  const copyMessage = async () => {
    try {
      await navigator.clipboard.writeText(`${form.subject}\n\n${form.message}`);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    } catch {
      setError('Clipboard is not available in this browser.');
    }
  };

  const smtp = data?.smtp.configured ?? false;
  const webmail = data?.draft.webmailUrl;

  return (
    <div className="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-black/60 p-4 sm:p-8" onMouseDown={(event) => { if (event.target === event.currentTarget) onClose(); }}>
      <div role="dialog" aria-modal="true" aria-labelledby="email-dialog-title" className="w-full max-w-2xl rounded-lg border border-white/10 bg-surface shadow-panel">
        <div className="flex items-center justify-between border-b border-white/10 px-5 py-3">
          <h2 id="email-dialog-title" className="inline-flex items-center gap-2 text-base font-semibold text-white"><Mail className="h-4 w-4 text-brand-300" />Email to senior</h2>
          <button type="button" onClick={onClose} aria-label="Close" className="rounded p-1 text-slate-400 hover:bg-white/[0.06] hover:text-white"><X className="h-4 w-4" /></button>
        </div>

        <div className="space-y-4 px-5 py-4">
          {loadError ? <div className="text-sm text-red-300">{loadError}</div> : null}
          {!data && !loadError ? <div className="text-sm text-slate-400">Preparing the email…</div> : null}

          {data && !smtp ? (
            <div className="flex items-start gap-2 rounded-md border border-amber-500/30 bg-amber-500/[0.07] px-3 py-2 text-sm text-amber-100">
              <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-amber-400" />
              <span>Sending from the dashboard is not set up yet (SMTP settings on the server). Use the team webmail for now: download the PDF, open webmail, paste the message and attach the file.</span>
            </div>
          ) : null}

          {data ? (
            <>
              {smtp ? (
                <div className="text-xs text-slate-500">
                  From: <span className="text-slate-300">{data.draft.sentAs?.from ?? data.smtp.from}</span>
                  {data.draft.sentAs?.replyTo ? <> · replies go to <span className="text-slate-300">{data.draft.sentAs.replyTo}</span></> : null}
                  {data.draft.sentAs && !data.draft.sentAs.sender ? <> · <span className="text-amber-300/80">add an email to your account to send under your own name</span></> : null}
                </div>
              ) : null}
              <label className="block text-sm text-slate-400">
                To
                <RecipientInput value={form.to} onChange={(to) => setForm((current) => ({ ...current, to }))} placeholder="Type a name or email…" className={field} />
              </label>
              <label className="block text-sm text-slate-400">
                CC
                <RecipientInput value={form.cc} onChange={(cc) => setForm((current) => ({ ...current, cc }))} placeholder="Type a name or email…" className={field} />
              </label>
              <label className="block text-sm text-slate-400">
                Subject
                <input value={form.subject} onChange={(event) => setForm({ ...form, subject: event.target.value })} maxLength={200} className={field} />
              </label>
              <label className="block text-sm text-slate-400">
                Message
                <textarea value={form.message} onChange={(event) => setForm({ ...form, message: event.target.value })} rows={8} maxLength={10000} className={field} />
              </label>
              {smtp ? (
                <div className="flex flex-wrap items-center gap-4 text-sm text-slate-300">
                  <span className="text-slate-500">Attach:</span>
                  <label className="inline-flex items-center gap-2"><input type="checkbox" checked={form.pdf} onChange={(event) => setForm({ ...form, pdf: event.target.checked })} className="h-4 w-4 accent-brand-500" />PDF report</label>
                  <label className="inline-flex items-center gap-2"><input type="checkbox" checked={form.csv} onChange={(event) => setForm({ ...form, csv: event.target.checked })} className="h-4 w-4 accent-brand-500" />CSV {record.kind === 'escalation' ? '(evidence events)' : '(tables)'}</label>
                </div>
              ) : null}
              {error ? <div className="text-sm text-red-300">{error}</div> : null}
            </>
          ) : null}
        </div>

        {data ? (
          <div className="flex flex-wrap items-center justify-between gap-3 border-t border-white/10 px-5 py-3">
            <div className="flex flex-wrap gap-2">
              {webmail ? <a href={webmail} target="_blank" rel="noopener noreferrer" className={button}><ExternalLink className="h-3.5 w-3.5" />Open webmail</a> : null}
              {!smtp ? <a href={downloadUrl(record.id, 'pdf')} className={button}><Download className="h-3.5 w-3.5" />Download PDF</a> : null}
              {!smtp ? <button type="button" onClick={() => void copyMessage()} className={button}>{copied ? <Check className="h-3.5 w-3.5 text-emerald-400" /> : <Copy className="h-3.5 w-3.5" />}{copied ? 'Copied' : 'Copy message'}</button> : null}
            </div>
            {smtp ? (
              <button type="button" onClick={() => void send()} disabled={busy || !splitList(form.to).length || !form.subject.trim() || !form.message.trim()} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-4 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600 disabled:opacity-50">
                {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Send className="h-4 w-4" />}Send email
              </button>
            ) : null}
          </div>
        ) : null}
      </div>
    </div>
  );
}
