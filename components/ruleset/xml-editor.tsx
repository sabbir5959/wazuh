"use client";

import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react';
import { ChevronDown, ChevronUp, MessageSquare, Search, X } from 'lucide-react';

// A plain <textarea> with the XML painted behind it.
//
// Not a code-editor library: the file here is a few hundred lines of Wazuh XML, and a textarea
// keeps the things people expect for free — native undo, spellcheck off, select-all, the caret
// their OS draws. The colour comes from a <pre> underneath holding the same text, scrolled in
// step; the textarea above it has transparent text and its own caret. The two must agree on
// every metric, so both use the same font, size, line height, padding and `white-space: pre`.

type Seg = { start: number; end: number; cls: string };

/** Past this the painting costs more than it is worth; the editor falls back to plain text. */
const HIGHLIGHT_LIMIT = 250_000;
const INDENT = '  ';

const escape = (text: string) => text.replace(/[&<>]/g, (ch) => (ch === '&' ? '&amp;' : ch === '<' ? '&lt;' : '&gt;'));

/**
 * Splits XML into coloured runs. A hand-written scan rather than a regex sweep because an
 * attribute value may hold anything — `>` and `<!--` included — and only the scan knows whether
 * it is inside a tag, a comment or ordinary text.
 */
function tokenize(xml: string): Seg[] {
  const out: Seg[] = [];
  const push = (start: number, end: number, cls: string) => { if (end > start) out.push({ start, end, cls }); };
  let i = 0;

  while (i < xml.length) {
    const next = xml.indexOf('<', i);
    if (next === -1) { push(i, xml.length, 'xx'); break; }
    push(i, next, 'xx');
    i = next;

    // The three things that run to a fixed closer, whatever is inside them.
    const closer = xml.startsWith('<!--', i) ? '-->' : xml.startsWith('<![CDATA[', i) ? ']]>' : xml.startsWith('<?', i) ? '?>' : null;
    if (closer) {
      const end = xml.indexOf(closer, i + 2);
      const stop = end === -1 ? xml.length : end + closer.length;
      push(i, stop, closer === '-->' ? 'xc' : 'xd');
      i = stop;
      continue;
    }

    // An element: the name, then attributes until the tag closes.
    const name = /^<\/?[A-Za-z_][\w.:-]*/.exec(xml.slice(i));
    if (!name) { push(i, i + 1, 'xx'); i += 1; continue; }
    const lead = xml.startsWith('</', i) ? 2 : 1;
    push(i, i + lead, 'xp');
    push(i + lead, i + name[0].length, 'xt');
    i += name[0].length;

    while (i < xml.length) {
      const ch = xml[i];
      if (ch === '>') { push(i, i + 1, 'xp'); i += 1; break; }
      if (ch === '/' && xml[i + 1] === '>') { push(i, i + 2, 'xp'); i += 2; break; }
      if (ch === '"' || ch === "'") {
        const end = xml.indexOf(ch, i + 1);
        const stop = end === -1 ? xml.length : end + 1;
        push(i, stop, 'xv');
        i = stop;
        continue;
      }
      const attr = /^[A-Za-z_][\w.:-]*/.exec(xml.slice(i));
      if (attr) { push(i, i + attr[0].length, 'xa'); i += attr[0].length; continue; }
      push(i, i + 1, 'xp');
      i += 1;
    }
  }
  return out;
}

/** The coloured text, with every search hit wrapped and the current one marked. */
function paint(xml: string, segments: Seg[], hits: number[], length: number, current: number): string {
  let html = '';
  let hit = 0;
  for (const seg of segments) {
    let at = seg.start;
    while (at < seg.end) {
      // Skip hits that ended before this run, then take the next one that overlaps it.
      while (hit < hits.length && hits[hit] + length <= at) hit += 1;
      const start = hit < hits.length ? hits[hit] : Infinity;
      if (start >= seg.end) { html += `<span class="${seg.cls}">${escape(xml.slice(at, seg.end))}</span>`; break; }
      if (start > at) html += `<span class="${seg.cls}">${escape(xml.slice(at, start))}</span>`;
      const stop = Math.min(start + length, seg.end);
      html += `<mark class="xm${hit === current ? ' xm-on' : ''}">${escape(xml.slice(Math.max(at, start), stop))}</mark>`;
      at = stop;
    }
  }
  // A trailing newline leaves the <pre> one line shorter than the textarea; this keeps them level.
  return `${html}\n`;
}

function findAll(xml: string, needle: string): number[] {
  if (!needle) return [];
  const hay = xml.toLowerCase();
  const term = needle.toLowerCase();
  const out: number[] = [];
  for (let at = hay.indexOf(term); at !== -1 && out.length < 5000; at = hay.indexOf(term, at + term.length)) out.push(at);
  return out;
}

type Props = {
  value: string;
  onChange: (value: string) => void;
  readOnly?: boolean;
  label: string;
};

export function XmlEditor({ value, onChange, readOnly = false, label }: Props) {
  const area = useRef<HTMLTextAreaElement>(null);
  const pre = useRef<HTMLPreElement>(null);
  const gutter = useRef<HTMLDivElement>(null);
  const finder = useRef<HTMLInputElement>(null);
  const measure = useRef<HTMLCanvasElement | null>(null);

  const [query, setQuery] = useState('');
  const [current, setCurrent] = useState(0);
  // Whether the caret has been moved to a hit yet, so the first Enter lands on the first one.
  const jumped = useRef(false);

  const hits = useMemo(() => findAll(value, query), [value, query]);
  const lines = useMemo(() => value.split('\n').length, [value]);
  const numbers = useMemo(() => Array.from({ length: lines }, (_, index) => <div key={index}>{index + 1}</div>), [lines]);
  const html = useMemo(
    () => (value.length > HIGHLIGHT_LIMIT ? escape(value) + '\n' : paint(value, tokenize(value), hits, query.length, current)),
    [value, hits, query.length, current]
  );

  useEffect(() => { setCurrent(0); jumped.current = false; }, [query]);

  const sync = useCallback(() => {
    const box = area.current;
    if (!box) return;
    if (pre.current) { pre.current.scrollTop = box.scrollTop; pre.current.scrollLeft = box.scrollLeft; }
    if (gutter.current) gutter.current.scrollTop = box.scrollTop;
  }, []);

  // The painted layer is re-rendered on every change, which resets its scroll to the top.
  useLayoutEffect(sync, [html, sync]);

  /**
   * Selects a hit and scrolls it into view. Deliberately without focusing the textarea: focus
   * stays in the find box so Enter can walk the hits, the way a browser's own find bar does —
   * and so a stray Enter cannot type a newline into the file.
   */
  const show = useCallback((index: number) => {
    const box = area.current;
    if (!box || !hits.length) return;
    const wrapped = ((index % hits.length) + hits.length) % hits.length;
    const start = hits[wrapped];
    setCurrent(wrapped);
    jumped.current = true;
    box.setSelectionRange(start, start + query.length);

    const before = value.slice(0, start);
    const style = getComputedStyle(box);
    const height = parseFloat(style.lineHeight) || 20;
    const top = (before.split('\n').length - 1) * height;
    if (top < box.scrollTop || top > box.scrollTop + box.clientHeight - height * 2) {
      box.scrollTop = Math.max(0, top - box.clientHeight / 3);
    }

    // The file does not wrap, so a hit can be far off to the right. One character is as wide as
    // any other here, which is the whole reason the painted layer lines up at all.
    const column = start - (before.lastIndexOf('\n') + 1);
    const canvas = measure.current ?? (measure.current = document.createElement('canvas'));
    const pen = canvas.getContext('2d');
    if (pen) {
      pen.font = `${style.fontSize} ${style.fontFamily}`;
      const left = column * pen.measureText('0').width;
      if (left < box.scrollLeft || left > box.scrollLeft + box.clientWidth - 80) {
        box.scrollLeft = Math.max(0, left - box.clientWidth / 3);
      }
    }
    sync();
  }, [hits, query.length, value, sync]);

  /** Enter and the arrows walk the hits; the first press lands on the hit we are already on. */
  const step = useCallback((delta: number) => show(jumped.current ? current + delta : current), [current, show]);

  /** Writes through the browser so the change lands on the native undo stack. */
  const replace = useCallback((start: number, end: number, text: string, select?: [number, number]) => {
    const box = area.current;
    if (!box) return;
    box.focus({ preventScroll: true });
    box.setSelectionRange(start, end);
    const wrote = document.execCommand?.('insertText', false, text);
    if (!wrote) {
      onChange(`${value.slice(0, start)}${text}${value.slice(end)}`);
    }
    const [from, to] = select ?? [start + text.length, start + text.length];
    requestAnimationFrame(() => box.setSelectionRange(from, to));
  }, [onChange, value]);

  /** Comments the selected lines, or uncomments them if they are already a comment block. */
  const toggleComment = useCallback(() => {
    const box = area.current;
    if (!box || readOnly) return;
    const from = value.lastIndexOf('\n', box.selectionStart - 1) + 1;
    const lineEnd = value.indexOf('\n', box.selectionEnd);
    const to = lineEnd === -1 ? value.length : lineEnd;
    const block = value.slice(from, to);

    if (!block.trim()) { replace(from, to, `${block}<!--  -->`, [from + block.length + 5, from + block.length + 5]); return; }
    const trimmed = block.trim();
    if (trimmed.startsWith('<!--') && trimmed.endsWith('-->')) {
      const inner = trimmed.slice(4, -3).replace(/^[ \t]/, '').replace(/[ \t]$/, '');
      const indent = block.slice(0, block.indexOf(trimmed));
      replace(from, to, indent + inner, [from, from + indent.length + inner.length]);
      return;
    }
    const indent = /^[ \t]*/.exec(block)![0];
    const body = block.slice(indent.length);
    const next = block.includes('\n') ? `${indent}<!--\n${body}\n${indent}-->` : `${indent}<!-- ${body} -->`;
    replace(from, to, next, [from, from + next.length]);
  }, [readOnly, replace, value]);

  const onKeyDown = (event: React.KeyboardEvent<HTMLTextAreaElement>) => {
    const box = area.current;
    if (!box) return;
    if ((event.ctrlKey || event.metaKey) && event.key === 'f') { event.preventDefault(); finder.current?.select(); return; }
    if ((event.ctrlKey || event.metaKey) && event.key === '/') { event.preventDefault(); toggleComment(); return; }
    if (event.key === 'Tab' && !readOnly) {
      event.preventDefault();
      replace(box.selectionStart, box.selectionEnd, INDENT);
    }
  };

  const findBar = (
    <div className="flex flex-wrap items-center gap-2">
      <label className="relative flex min-w-[200px] flex-1 items-center">
        <Search className="pointer-events-none absolute left-2.5 h-3.5 w-3.5 text-slate-500" />
        <input
          ref={finder}
          value={query}
          onChange={(event) => setQuery(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter') { event.preventDefault(); step(event.shiftKey ? -1 : 1); }
            if (event.key === 'Escape') setQuery('');
          }}
          placeholder="Find in this file — a rule ID, a field, any text…"
          aria-label="Find in this file"
          className="w-full rounded-md border border-white/10 bg-slate-950/70 py-1.5 pl-8 pr-20 font-mono text-xs text-slate-100 outline-none placeholder:font-sans placeholder:text-slate-600 focus:border-brand-500/40"
        />
        {query ? (
          <span className="absolute right-2 flex items-center gap-1 text-[11px] text-slate-500">
            {hits.length ? `${current + 1}/${hits.length}` : 'none'}
            <button type="button" onClick={() => setQuery('')} aria-label="Clear the search" className="rounded p-0.5 hover:bg-white/10 hover:text-slate-200"><X className="h-3 w-3" /></button>
          </span>
        ) : null}
      </label>
      <div className="flex items-center gap-1">
        <button type="button" onClick={() => step(-1)} disabled={!hits.length} aria-label="Previous match" className="rounded-md border border-white/10 p-1.5 text-slate-400 hover:bg-white/[0.06] hover:text-slate-200 disabled:opacity-40"><ChevronUp className="h-3.5 w-3.5" /></button>
        <button type="button" onClick={() => step(1)} disabled={!hits.length} aria-label="Next match" className="rounded-md border border-white/10 p-1.5 text-slate-400 hover:bg-white/[0.06] hover:text-slate-200 disabled:opacity-40"><ChevronDown className="h-3.5 w-3.5" /></button>
      </div>
      {!readOnly ? (
        <button type="button" onClick={toggleComment} title="Comment or uncomment the selected lines (Ctrl + /)" className="inline-flex items-center gap-1.5 rounded-md border border-white/10 px-2.5 py-1.5 text-xs text-slate-300 hover:bg-white/[0.06]">
          <MessageSquare className="h-3.5 w-3.5" />Comment
        </button>
      ) : null}
    </div>
  );

  return (
    <div className="space-y-2">
      {findBar}
      <div className="flex h-[calc(100vh-17rem)] min-h-[20rem] overflow-hidden rounded-md border border-white/10 bg-slate-950/80 focus-within:border-brand-500/40">
        {/*
          The numbers are absolutely positioned inside this column, so the gutter adds no height
          of its own. In flow they would make the row as tall as the whole file — stretching the
          painted layer past the bottom of the textarea, which only shows `rows` lines.
          The font classes sit here too, so the `ch` width below is measured in the mono font.
        */}
        <div aria-hidden className="relative shrink-0 border-r border-white/[0.06] bg-white/[0.02] font-mono text-xs leading-5" style={{ width: `calc(${String(lines).length}ch + 1.25rem)` }}>
          <div ref={gutter} className="xml-gutter absolute inset-0 select-none overflow-hidden py-3 pr-2 text-right text-slate-600">
            {numbers}
          </div>
        </div>
        <div className="relative min-w-0 flex-1">
          <pre ref={pre} aria-hidden className="xml-paint pointer-events-none absolute inset-0 overflow-hidden p-3 font-mono text-xs leading-5" dangerouslySetInnerHTML={{ __html: html }} />
          <textarea
            ref={area}
            value={value}
            onChange={(event) => onChange(event.target.value)}
            onScroll={sync}
            onKeyDown={onKeyDown}
            readOnly={readOnly}
            spellCheck={false}
            wrap="off"
            aria-label={label}
            className="xml-paint relative block h-full w-full resize-none overflow-auto bg-transparent p-3 font-mono text-xs leading-5 text-transparent caret-brand-300 outline-none"
          />
        </div>
      </div>
    </div>
  );
}
