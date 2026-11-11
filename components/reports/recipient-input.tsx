"use client";

import { useEffect, useRef, useState } from 'react';
import { BookUser, Clock, Users } from 'lucide-react';

// Email address field (comma separated) that suggests people while typing a name or address, from
// Zimbra's directory and contacts plus addresses already used in the dashboard.

type Suggestion = { name: string; email: string; source: 'directory' | 'contacts' | 'recent'; group?: boolean };

const SOURCE = {
  directory: { label: 'Directory', icon: Users },
  contacts: { label: 'Contacts', icon: BookUser },
  recent: { label: 'Recent', icon: Clock }
} as const;

// The address being typed is whatever follows the last separator.
function splitCurrent(value: string) {
  const match = value.match(/^(.*[,;]\s*)?([^,;]*)$/);
  return { before: match?.[1] ?? '', current: (match?.[2] ?? '').trim() };
}

export function RecipientInput({ value, onChange, placeholder, className, id }: { value: string; onChange: (value: string) => void; placeholder?: string; className?: string; id?: string }) {
  const [items, setItems] = useState<Suggestion[]>([]);
  const [active, setActive] = useState(0);
  const [open, setOpen] = useState(false);
  const [focused, setFocused] = useState(false);
  const wrapper = useRef<HTMLDivElement>(null);
  const input = useRef<HTMLInputElement>(null);
  const { before, current } = splitCurrent(value);

  useEffect(() => {
    if (!focused || current.length < 2) {
      setItems([]);
      return;
    }
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      fetch(`/api/reports/email/contacts?q=${encodeURIComponent(current)}`, { cache: 'no-store', signal: controller.signal })
        .then((response) => response.json())
        .then((payload) => {
          // Addresses already in the field are not suggested again.
          const chosen = new Set(before.split(/[\s,;]+/).map((item) => item.trim().toLowerCase()).filter(Boolean));
          const next = ((payload?.suggestions ?? []) as Suggestion[]).filter((item) => !chosen.has(item.email));
          setItems(next);
          setActive(0);
          setOpen(next.length > 0);
        })
        .catch(() => undefined);
    }, 200);
    return () => {
      controller.abort();
      window.clearTimeout(timer);
    };
  }, [current, focused]); // eslint-disable-line react-hooks/exhaustive-deps

  useEffect(() => {
    if (!open) return;
    const close = (event: MouseEvent) => { if (!wrapper.current?.contains(event.target as Node)) setOpen(false); };
    document.addEventListener('mousedown', close);
    return () => document.removeEventListener('mousedown', close);
  }, [open]);

  const pick = (item: Suggestion) => {
    onChange(`${before}${item.email}, `);
    setOpen(false);
    setItems([]);
    input.current?.focus();
  };

  const onKeyDown = (event: React.KeyboardEvent<HTMLInputElement>) => {
    if (!open || !items.length) return;
    if (event.key === 'ArrowDown') { event.preventDefault(); setActive((index) => (index + 1) % items.length); }
    else if (event.key === 'ArrowUp') { event.preventDefault(); setActive((index) => (index - 1 + items.length) % items.length); }
    else if (event.key === 'Enter' || (event.key === 'Tab' && current)) { event.preventDefault(); pick(items[active]); }
    else if (event.key === 'Escape') { event.stopPropagation(); setOpen(false); }
  };

  return (
    <div ref={wrapper} className="relative">
      <input
        ref={input}
        id={id}
        value={value}
        onChange={(event) => onChange(event.target.value)}
        onKeyDown={onKeyDown}
        onFocus={() => { setFocused(true); if (items.length) setOpen(true); }}
        onBlur={() => setFocused(false)}
        placeholder={placeholder}
        autoComplete="off"
        role="combobox"
        aria-expanded={open}
        aria-autocomplete="list"
        className={className}
      />
      {open ? (
        <ul role="listbox" className="absolute left-0 right-0 z-50 mt-1 max-h-72 overflow-y-auto rounded-md border border-white/10 bg-surface py-1 shadow-panel">
          {items.map((item, index) => {
            const source = SOURCE[item.source];
            return (
              <li key={item.email} role="option" aria-selected={index === active}>
                <button
                  type="button"
                  // mousedown keeps focus in the input, so the list does not close before the click lands.
                  onMouseDown={(event) => { event.preventDefault(); pick(item); }}
                  onMouseEnter={() => setActive(index)}
                  className={`flex w-full items-center gap-3 px-3 py-2 text-left ${index === active ? 'bg-white/[0.07]' : ''}`}
                >
                  <source.icon className="h-4 w-4 shrink-0 text-slate-500" aria-hidden />
                  <span className="min-w-0 flex-1">
                    {item.name ? <span className="block truncate text-sm text-slate-100">{item.name}{item.group ? ' (group)' : ''}</span> : null}
                    <span className={`block truncate ${item.name ? 'text-xs text-slate-400' : 'text-sm text-slate-100'}`}>{item.email}</span>
                  </span>
                  <span className="shrink-0 text-[11px] text-slate-500">{source.label}</span>
                </button>
              </li>
            );
          })}
        </ul>
      ) : null}
    </div>
  );
}
