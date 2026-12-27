"use client";

import { useCallback, useEffect, useState } from 'react';
import { PAYNEXT_BRAND } from '@/lib/paynext-brand';

// The opening scene before the sign-in form, played across the whole screen: a field of monitored
// endpoints, attacks converging on one of them from every edge, the reticle closing, the block —
// and then the wordmark. Decoration only, so the browser is asked for reduced motion first, and a
// Skip control is always there for anyone in a hurry.
//
// Nothing dismisses it by accident: a stray click or keypress used to end it, which made it feel
// broken. Only the Skip button and the clock below do.
//
// Once per tab: a session that expires and bounces the operator back here should not make them
// sit through it again. The inline script applies that decision before first paint, because the
// overlay is in the server-rendered HTML — without it, a returning operator would see a flash of
// the splash before React could take it away.

const KEY = 'soc.intro.seen';

/** Fired when the scene is over, so the sign-in form knows when it may take focus. */
export const INTRO_DONE = 'soc.intro.done';

/**
 * The scene, in seconds. The CSS in globals.css runs off the same clock — the numbers here reach
 * it as the --at custom property and as animation-delay — so a beat moved here moves on screen.
 * Shorten `end` and everything after it to make the whole thing quicker.
 */
const T = {
  /** The block: every red thing on screen ends here, and the stamp lands. */
  blocked: 4.3,
  /** The wordmark settles in, once the stamp has gone. */
  title: 5.5,
  /** Last fade ends here; the overlay leaves the DOM 0.3s later. */
  end: 9.2
};

const GUARD = `try{if(sessionStorage.getItem('${KEY}')==='1')document.documentElement.dataset.socIntro='seen'}catch(e){}`;

/** Typing speed, seconds per character. Slow enough to read along with. */
const PER_CHAR = 0.026;

const LINES: { text: string; at: number; tone?: 'bad' | 'good' }[] = [
  { text: '> perimeter sweep · 1,482 agents online', at: 1.0 },
  { text: '> anomalous session 185.243.115.44', at: 1.9 },
  { text: '! brute force identified · sshd', at: 2.8, tone: 'bad' },
  { text: '> active response · firewall-drop', at: 3.5 },
  { text: '# source blocked · 600s', at: T.blocked, tone: 'good' }
];

/** The monitored estate, scattered over the whole viewport. One of them is about to have a bad day. */
const NODES = [
  [8, 24], [16, 66], [23, 39], [31, 83], [38, 17], [46, 57], [52, 88], [58, 29],
  [64, 71], [78, 59], [85, 81], [90, 35], [94, 67], [12, 87], [27, 12], [69, 14]
];

/** Where the hostile traffic lands, in viewport percent. The reticle and the beams share it. */
const HOSTILE = { left: '71%', top: '27%' };

/** Attack vectors, by the angle they run in along, and when each one arrives. */
const BEAMS = [
  { angle: 196, at: 1.6 },
  { angle: 248, at: 1.95 },
  { angle: 312, at: 2.3 },
  { angle: 18, at: 2.65 },
  { angle: 74, at: 3.0 },
  { angle: 134, at: 3.35 }
];

const STATS = [
  { label: 'Agents', value: '1,482' },
  { label: 'Events/min', value: '3,204' }
];

/** True when the scene is about to play, so the form can hold focus until it ends. */
export function introWillPlay(): boolean {
  if (typeof window === 'undefined') return false;
  try {
    if (window.sessionStorage.getItem(KEY) === '1') return false;
  } catch {
    // Treated as unseen.
  }
  return !window.matchMedia('(prefers-reduced-motion: reduce)').matches;
}

export function IntroSplash() {
  const [done, setDone] = useState(false);

  const finish = useCallback(() => {
    try {
      window.sessionStorage.setItem(KEY, '1');
    } catch {
      // Without storage it simply plays again next time; nothing else depends on it.
    }
    setDone(true);
    window.dispatchEvent(new Event(INTRO_DONE));
  }, []);

  useEffect(() => {
    if (!introWillPlay()) {
      setDone(true);
      return;
    }
    const timer = window.setTimeout(finish, (T.end + 0.3) * 1000);
    return () => window.clearTimeout(timer);
  }, [finish]);

  if (done) return null;

  return (
    <>
      <script dangerouslySetInnerHTML={{ __html: GUARD }} />
      <div className="intro-stage fixed inset-0 z-[100] overflow-hidden bg-[#04080f]">
        {/* Ground: grid, the axes drawing themselves across the full width and height, a scan. */}
        <div className="auth-grid pointer-events-none absolute inset-0" aria-hidden="true" />
        <div className="intro-axis-x pointer-events-none absolute inset-x-0 top-1/2 h-px" aria-hidden="true" />
        <div className="intro-axis-y pointer-events-none absolute inset-y-0 left-1/2 w-px" aria-hidden="true" />
        <div className="intro-scan pointer-events-none absolute inset-x-0 h-40" aria-hidden="true" />

        {/* The scope, as wide as the screen allows. */}
        <div className="intro-scope pointer-events-none absolute left-1/2 top-1/2 h-[min(84vmin,820px)] w-[min(84vmin,820px)]" aria-hidden="true">
          <div className="absolute inset-0 rounded-full border border-brand-500/20" />
          <div className="absolute inset-[14%] rounded-full border border-brand-500/15" />
          <div className="absolute inset-[30%] rounded-full border border-brand-500/10" />
          <div className="absolute inset-[46%] rounded-full border border-brand-500/5" />
          <div className="intro-sweep absolute inset-0 rounded-full" />
        </div>

        {/* The estate. */}
        {NODES.map(([left, top], index) => (
          <span
            key={`${left}-${top}`}
            className="intro-node pointer-events-none absolute h-1.5 w-1.5 rounded-full bg-brand-300/70"
            style={{ left: `${left}%`, top: `${top}%`, '--at': `${(0.9 + index * 0.07).toFixed(2)}s` } as React.CSSProperties}
            aria-hidden="true"
          />
        ))}

        {/* Attack vectors converging on one of them. */}
        {BEAMS.map((beam) => (
          <div
            key={beam.angle}
            className="intro-beam pointer-events-none absolute h-px w-[62vmax] origin-left"
            style={{ left: HOSTILE.left, top: HOSTILE.top, '--angle': `${beam.angle}deg`, '--at': `${beam.at}s` } as React.CSSProperties}
            aria-hidden="true"
          >
            <span className="intro-tracer absolute inset-y-0 left-0 block w-[18vmax]" />
          </div>
        ))}

        {/* The contact itself: found, locked, blocked. */}
        <div className="pointer-events-none absolute" style={{ left: HOSTILE.left, top: HOSTILE.top }} aria-hidden="true">
          <span className="intro-hostile absolute h-3 w-3 rounded-full bg-red-500 shadow-[0_0_26px_8px_rgb(var(--red-500)/0.5)]" />
          <span className="intro-burst absolute h-[22vmin] w-[22vmin] rounded-full border-2 border-red-500/60" />
          <span className="intro-lock absolute h-24 w-24">
            <span className="absolute left-0 top-0 h-6 w-6 border-l-2 border-t-2 border-red-400" />
            <span className="absolute right-0 top-0 h-6 w-6 border-r-2 border-t-2 border-red-400" />
            <span className="absolute bottom-0 left-0 h-6 w-6 border-b-2 border-l-2 border-red-400" />
            <span className="absolute bottom-0 right-0 h-6 w-6 border-b-2 border-r-2 border-red-400" />
            <span className="absolute -top-7 left-1/2 -translate-x-1/2 whitespace-nowrap font-mono text-[10px] uppercase tracking-[0.2em] text-red-400">185.243.115.44</span>
          </span>
        </div>

        <div className="intro-flash pointer-events-none absolute inset-0 bg-red-500/10" aria-hidden="true" />
        <div className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_at_center,transparent_30%,rgb(4_8_15/0.92)_100%)]" aria-hidden="true" />

        {/* HUD, in the corners, so the screen is used rather than decorated in the middle. */}
        <div className="intro-fade absolute left-6 top-6 font-mono text-[11px] uppercase tracking-[0.22em] text-slate-500 sm:left-10 sm:top-8" style={{ animationDelay: '0.45s' }} aria-hidden="true">
          <span className="flex items-center gap-2 text-emerald-400">
            <span className="relative flex h-1.5 w-1.5"><span className="auth-blip absolute inset-0 rounded-full bg-emerald-400" /><span className="relative h-1.5 w-1.5 rounded-full bg-emerald-400" /></span>
            Live
          </span>
          <span className="mt-2 block text-slate-600">Threat surveillance</span>
        </div>

        <div className="intro-fade absolute right-6 top-6 space-y-2 text-right font-mono text-[11px] uppercase tracking-[0.18em] sm:right-10 sm:top-8" style={{ animationDelay: '0.6s' }} aria-hidden="true">
          {STATS.map((stat) => (
            <div key={stat.label}>
              <span className="text-slate-600">{stat.label} </span>
              <span className="text-slate-300">{stat.value}</span>
            </div>
          ))}
          <div>
            <span className="text-slate-600">Blocked </span>
            {/* Flips the moment the response lands. */}
            <span className="relative inline-block min-w-[2ch] text-right">
              <span className="intro-count-out">00</span>
              <span className="intro-count-in absolute inset-0 text-red-400">01</span>
            </span>
          </div>
        </div>

        {/* The readout, typed out as the response actually runs. */}
        <div className="absolute bottom-6 left-6 space-y-1 font-mono text-[11px] leading-5 sm:bottom-10 sm:left-10 sm:text-xs" aria-hidden="true">
          {LINES.map((line) => (
            <div key={line.text} className={line.tone === 'bad' ? 'text-red-400' : line.tone === 'good' ? 'text-emerald-400' : 'text-slate-500'}>
              <span
                className="intro-type"
                style={{
                  '--chars': String(line.text.length),
                  '--at': `${line.at}s`,
                  '--dur': `${(line.text.length * PER_CHAR).toFixed(2)}s`
                } as React.CSSProperties}
              >
                {line.text}
              </span>
            </div>
          ))}
        </div>

        {/* Centre stage: the verdict, then the wordmark. */}
        <div className="pointer-events-none absolute inset-0" aria-hidden="true">
          <span className="intro-stamp absolute left-1/2 top-1/2 whitespace-nowrap rounded border border-red-500/50 bg-red-500/15 px-6 py-3 font-mono text-sm font-semibold uppercase tracking-[0.3em] text-red-300">
            Threat blocked
          </span>

          <div className="intro-wordmark absolute inset-x-0 top-1/2 flex flex-col items-center px-6 text-center text-[clamp(2.25rem,10vw,9.5rem)] font-semibold leading-[1.08] text-white">
            <div className="relative">
              <h1 className="intro-title">{PAYNEXT_BRAND.platformName}</h1>
              {/* Copies of the same letters stacked on the title: two that tear away from it in
                  cyan and magenta as it lands, and one lit by a gradient that sweeps across
                  once. Each inherits every font property from the wordmark, so they line up to
                  the pixel. */}
              <span className="intro-glitch intro-glitch-a absolute inset-0">{PAYNEXT_BRAND.platformName}</span>
              <span className="intro-glitch intro-glitch-b absolute inset-0">{PAYNEXT_BRAND.platformName}</span>
              <span className="intro-shine absolute inset-0">{PAYNEXT_BRAND.platformName}</span>
            </div>
            <span className="intro-rule mt-[0.22em] block h-px w-[min(34rem,70vw)]" />
            <span className="intro-subtitle mt-6 font-mono text-[clamp(0.6rem,1.1vw,0.8rem)] font-normal uppercase tracking-[0.42em] text-brand-300/80">
              {PAYNEXT_BRAND.platformSubtitle}
            </span>
          </div>
        </div>

        <button
          type="button"
          onClick={finish}
          className="absolute bottom-6 right-6 rounded-md border border-white/10 px-3 py-1.5 font-mono text-[11px] uppercase tracking-[0.18em] text-slate-500 transition hover:border-brand-500/40 hover:text-brand-200 sm:bottom-10 sm:right-10"
        >
          Skip intro
        </button>
      </div>
    </>
  );
}
