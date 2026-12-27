"use client";

import { useCallback, useEffect, useMemo, useState } from 'react';
import { FileCode2, FilePlus2, Loader2, Lock, RotateCcw, Save, Search, Trash2 } from 'lucide-react';
import { EmptyState } from '@/components/soc/empty-state';
import { useMe } from '@/components/auth/session-context';
import { alertDialog, confirmDialog, promptDialog } from '@/components/soc/confirm-dialog';
import { PANEL } from '@/components/analysis/analysis-ui';
import type { RulesetFile, RulesetKind } from '@/lib/wazuh/ruleset';
import { RulesetFrame, ValidationBanner, type Validation } from './ruleset-frame';
import { XmlEditor } from './xml-editor';

type FilesPayload = { status: string; kind: RulesetKind; files: RulesetFile[] };

const KINDS: Array<{ key: RulesetKind; label: string; dir: string }> = [
  { key: 'rules', label: 'Rules', dir: 'etc/rules' },
  { key: 'decoders', label: 'Decoders', dir: 'etc/decoders' }
];

// What a new file starts as, so nobody has to remember the shape of a Wazuh file.
const TEMPLATE: Record<RulesetKind, string> = {
  rules: `<group name="local,">

  <!-- Rule IDs 100000–120000 are reserved for your own rules. -->
  <rule id="100100" level="5">
    <if_sid>5716</if_sid>
    <match>my pattern</match>
    <description>Describe what this means to an analyst</description>
  </rule>

</group>`,
  decoders: `<!-- A decoder turns a raw log line into fields a rule can match on. -->
<decoder name="my-app">
  <program_name>my-app</program_name>
</decoder>

<decoder name="my-app-login">
  <parent>my-app</parent>
  <regex offset="after_parent">^user (\\S+) from (\\S+)</regex>
  <order>user, srcip</order>
</decoder>`
};


export function FilesEditor() {
  const canEdit = useMe().can('ruleset', 'edit');
  const [kind, setKind] = useState<RulesetKind>('rules');
  const [files, setFiles] = useState<RulesetFile[]>([]);
  const [listError, setListError] = useState<string | null>(null);
  const [listing, setListing] = useState(true);

  const [open, setOpen] = useState<{ filename: string; relativeDirname: string; custom: boolean } | null>(null);
  const [xml, setXml] = useState('');
  const [saved, setSaved] = useState('');
  const [loadingFile, setLoadingFile] = useState(false);
  const [busy, setBusy] = useState(false);
  const [validation, setValidation] = useState<Validation | null>(null);
  const [fileFilter, setFileFilter] = useState('');

  const dirty = open !== null && xml !== saved;
  const editable = canEdit && open !== null && open.custom;

  const loadList = useCallback(async (which: RulesetKind) => {
    setListing(true);
    setListError(null);
    try {
      const response = await fetch(`/api/ruleset/files?kind=${which}`, { cache: 'no-store' });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload?.error || 'The ruleset files could not be read');
      setFiles(payload.files ?? []);
    } catch (reason) {
      setFiles([]);
      setListError(reason instanceof Error ? reason.message : 'The ruleset files could not be read');
    } finally {
      setListing(false);
    }
  }, []);

  useEffect(() => { void loadList(kind); }, [kind, loadList]);

  const openFile = useCallback(async (file: { filename: string; relativeDirname: string; custom: boolean }, which: RulesetKind) => {
    setOpen(file);
    setLoadingFile(true);
    setValidation(null);
    try {
      const params = new URLSearchParams({ relativeDirname: file.relativeDirname });
      const response = await fetch(`/api/ruleset/files/${which}/${encodeURIComponent(file.filename)}?${params}`, { cache: 'no-store' });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload?.error || 'The file could not be read');
      setXml(payload.xml ?? '');
      setSaved(payload.xml ?? '');
    } catch (reason) {
      setXml('');
      setSaved('');
      void alertDialog({ title: 'Could not open the file', message: reason instanceof Error ? reason.message : 'Please try again.', tone: 'danger' });
    } finally {
      setLoadingFile(false);
    }
  }, []);

  // Deep link from the Rules and Decoders pages: /ruleset/files?kind=rules&file=x.xml&dir=etc/rules
  useEffect(() => {
    const params = new URLSearchParams(window.location.search);
    const wanted = params.get('file');
    const asked = params.get('kind');
    if (asked === 'decoders') setKind('decoders');
    if (!wanted) return;
    const dir = params.get('dir') ?? '';
    void openFile({ filename: wanted, relativeDirname: dir, custom: dir.startsWith('etc/') }, asked === 'decoders' ? 'decoders' : 'rules');
  }, [openFile]);

  // The stock ruleset is ~100 files, so the list needs a filter before it needs anything else.
  const matching = useMemo(() => {
    const needle = fileFilter.trim().toLowerCase();
    return needle ? files.filter((file) => file.filename.toLowerCase().includes(needle)) : files;
  }, [files, fileFilter]);
  const yours = useMemo(() => matching.filter((file) => file.custom), [matching]);
  const stock = useMemo(() => matching.filter((file) => !file.custom), [matching]);

  const newFile = async () => {
    const name = await promptDialog({
      title: `New ${kind === 'rules' ? 'rules' : 'decoders'} file`,
      message: `It is created in ${KINDS.find((item) => item.key === kind)!.dir} when you save.`,
      label: 'File name',
      placeholder: kind === 'rules' ? 'my_rules.xml' : 'my_decoders.xml',
      confirmLabel: 'Start editing'
    });
    if (!name) return;
    const filename = name.trim().endsWith('.xml') ? name.trim() : `${name.trim()}.xml`;
    setOpen({ filename, relativeDirname: KINDS.find((item) => item.key === kind)!.dir, custom: true });
    setXml(TEMPLATE[kind]);
    setSaved('');
    setValidation(null);
  };

  const save = async () => {
    if (!open) return;
    setBusy(true);
    try {
      const response = await fetch(`/api/ruleset/files/${kind}/${encodeURIComponent(open.filename)}`, {
        method: 'PUT',
        headers: { 'Content-Type': 'text/plain; charset=utf-8' },
        body: xml
      });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload?.error || 'The file could not be saved');
      setSaved(xml);
      setValidation(payload.validation ?? null);
      await loadList(kind);
      if (!payload.validation?.ok) {
        await alertDialog({
          title: 'Saved, but the manager cannot parse it',
          message: <>The file is written. Until it is fixed, restarting the manager will stop alert processing. Use <span className="text-slate-200">Undo</span> to put the previous contents back.</>,
          tone: 'danger'
        });
      }
    } catch (reason) {
      void alertDialog({ title: 'Could not save the file', message: reason instanceof Error ? reason.message : 'Please try again.', tone: 'danger' });
    } finally {
      setBusy(false);
    }
  };

  const remove = async () => {
    if (!open) return;
    const ok = await confirmDialog({
      title: 'Delete this file?',
      message: <><span className="text-slate-200">{open.relativeDirname}/{open.filename}</span> is removed from the manager. Every rule or decoder in it stops being loaded at the next restart.</>,
      confirmLabel: 'Delete file',
      tone: 'danger'
    });
    if (!ok) return;
    setBusy(true);
    try {
      const response = await fetch(`/api/ruleset/files/${kind}/${encodeURIComponent(open.filename)}`, { method: 'DELETE' });
      const payload = await response.json();
      if (!response.ok) throw new Error(payload?.error || 'The file could not be deleted');
      setOpen(null);
      setXml('');
      setSaved('');
      setValidation(payload.validation ?? null);
      await loadList(kind);
    } catch (reason) {
      void alertDialog({ title: 'Could not delete the file', message: reason instanceof Error ? reason.message : 'Please try again.', tone: 'danger' });
    } finally {
      setBusy(false);
    }
  };

  /** Stock files are replaced on upgrade, so editing one is offered as a copy into etc/. */
  const copyToYours = async () => {
    if (!open) return;
    const name = await promptDialog({
      title: 'Copy into your own file',
      message: `A copy is created in ${KINDS.find((item) => item.key === kind)!.dir}, where upgrades leave it alone. Remember that both files would then load — change the rule IDs, or lower the originals.`,
      label: 'File name',
      placeholder: `my_${open.filename}`,
      confirmLabel: 'Create the copy'
    });
    if (!name) return;
    const filename = name.trim().endsWith('.xml') ? name.trim() : `${name.trim()}.xml`;
    setOpen({ filename, relativeDirname: KINDS.find((item) => item.key === kind)!.dir, custom: true });
    setSaved('');
  };

  const fileButton = (file: RulesetFile) => (
    <button
      key={`${file.relativeDirname}/${file.filename}`}
      type="button"
      onClick={() => void openFile(file, kind)}
      className={`flex w-full items-center gap-2 rounded px-2 py-1.5 text-left text-sm transition ${
        open?.filename === file.filename && open.relativeDirname === file.relativeDirname ? 'bg-brand-500/15 text-brand-100' : 'text-slate-300 hover:bg-white/[0.05]'
      }`}
    >
      {file.custom ? <FileCode2 className="h-3.5 w-3.5 shrink-0 text-slate-500" /> : <Lock className="h-3.5 w-3.5 shrink-0 text-slate-600" />}
      <span className="truncate font-mono text-xs">{file.filename}</span>
    </button>
  );

  return (
    <RulesetFrame
      title="Files"
      help="The XML on disk. Files under etc/ are yours and survive upgrades; the stock Wazuh ruleset is read-only here."
      actions={canEdit ? (
        <button type="button" onClick={() => void newFile()} className="inline-flex items-center gap-2 rounded-md bg-brand-500 px-3 py-2 text-sm font-medium text-[#04141b] hover:bg-brand-600">
          <FilePlus2 className="h-4 w-4" />New {kind === 'rules' ? 'rules' : 'decoders'} file
        </button>
      ) : undefined}
    >
      <ValidationBanner validation={validation} checking={false} onCheck={() => setValidation(null)} />

      {listError ? <EmptyState title="The ruleset files could not be read" description={listError} /> : null}

      <div className="grid gap-4 lg:grid-cols-[280px_1fr]">
        <aside className={`${PANEL} flex max-h-[calc(100vh-13rem)] flex-col`}>
          <div className="mb-3 flex gap-2">
            {KINDS.map((item) => (
              <button
                key={item.key}
                type="button"
                onClick={() => { setKind(item.key); setOpen(null); setXml(''); setSaved(''); }}
                aria-pressed={kind === item.key}
                className={`flex-1 rounded-md border px-3 py-1.5 text-sm transition ${kind === item.key ? 'border-brand-500/40 bg-brand-500/10 text-brand-100' : 'border-white/10 bg-white/[0.03] text-slate-300 hover:bg-white/[0.06]'}`}
              >
                {item.label}
              </button>
            ))}
          </div>
          {listing ? <div className="text-sm text-slate-400">Loading files…</div> : null}
          <label className="relative mb-3 flex items-center">
            <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-500" />
            <input
              value={fileFilter}
              onChange={(event) => setFileFilter(event.target.value)}
              placeholder="Filter file names…"
              aria-label="Filter file names"
              className="w-full rounded-md border border-white/10 bg-slate-950/70 py-1.5 pl-8 pr-2 text-sm text-slate-100 outline-none placeholder:text-slate-600 focus:border-brand-500/40"
            />
          </label>
          <div className="-mx-1 min-h-0 flex-1 overflow-auto px-1">
          <div className="mb-1 text-xs uppercase tracking-wide text-slate-500">Yours · {KINDS.find((item) => item.key === kind)!.dir}</div>
          {yours.length ? yours.map(fileButton) : <div className="px-2 py-1.5 text-xs text-slate-600">{fileFilter ? 'No file of yours matches.' : 'No file of your own yet.'}</div>}
          <div className="mb-1 mt-4 text-xs uppercase tracking-wide text-slate-500">Stock Wazuh · read-only</div>
          {stock.length ? stock.map(fileButton) : <div className="px-2 py-1.5 text-xs text-slate-600">No stock file matches.</div>}
          </div>
        </aside>

        <section className={PANEL}>
          {!open ? (
            <div className="py-10 text-center text-sm text-slate-500">Pick a file on the left{canEdit ? ', or start a new one' : ''}.</div>
          ) : (
            <>
              <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
                <div className="min-w-0">
                  <div className="font-mono text-sm text-slate-100">{open.relativeDirname}/{open.filename}</div>
                  <div className="text-xs text-slate-500">{open.custom ? 'Yours — editable, kept across upgrades' : 'Stock Wazuh file — replaced on upgrade, so it is read-only here'}</div>
                </div>
                <div className="flex flex-wrap items-center gap-2">
                  {dirty ? (
                    <button type="button" onClick={() => setXml(saved)} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-2.5 py-1.5 text-sm text-slate-300 hover:bg-white/[0.06]">
                      <RotateCcw className="h-4 w-4" />Undo
                    </button>
                  ) : null}
                  {!open.custom && canEdit ? (
                    <button type="button" onClick={() => void copyToYours()} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-2.5 py-1.5 text-sm text-slate-300 hover:bg-white/[0.06]">
                      <FilePlus2 className="h-4 w-4" />Copy into your own file
                    </button>
                  ) : null}
                  {editable && saved ? (
                    <button type="button" onClick={() => void remove()} disabled={busy} className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-2.5 py-1.5 text-sm text-slate-400 hover:border-red-500/30 hover:text-red-300 disabled:opacity-50">
                      <Trash2 className="h-4 w-4" />Delete
                    </button>
                  ) : null}
                  {editable ? (
                    <button
                      type="button"
                      onClick={() => void save()}
                      disabled={!dirty || busy}
                      title={dirty ? undefined : 'No changes to save'}
                      className={`inline-flex items-center gap-2 rounded-md px-3 py-1.5 text-sm font-medium transition-colors ${
                        dirty || busy ? 'bg-brand-500 text-[#04141b] hover:bg-brand-600' : 'border border-white/10 bg-white/[0.03] text-slate-500'
                      }`}
                    >
                      {busy ? <Loader2 className="h-4 w-4 animate-spin" /> : <Save className="h-4 w-4" />}{busy ? 'Saving…' : 'Save'}
                    </button>
                  ) : null}
                </div>
              </div>

              {loadingFile ? (
                <div className="py-10 text-center text-sm text-slate-400">Loading the file…</div>
              ) : (
                <>
                  <XmlEditor
                    value={xml}
                    onChange={setXml}
                    readOnly={!editable}
                    label={`${open.filename} contents`}
                  />
                </>
              )}
            </>
          )}
        </section>
      </div>
    </RulesetFrame>
  );
}
