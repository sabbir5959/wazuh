// The mark in the top bar: a shield (the SOC) cut by a pulse line (the live feed).
export function Logo({ className = 'h-8 w-8' }: { className?: string }) {
  return (
    <svg viewBox="0 0 40 40" className={className} role="img" aria-hidden focusable="false">
      <defs>
        <linearGradient id="soc-logo-face" x1="0" y1="0" x2="1" y2="1">
          <stop offset="0%" stopColor="#10bfdd" />
          <stop offset="100%" stopColor="#1d6fa5" />
        </linearGradient>
      </defs>
      <path d="M20 3.2 6.6 8.1v11.4c0 7.9 5.3 14.4 13.4 17.3 8.1-2.9 13.4-9.4 13.4-17.3V8.1Z" fill="url(#soc-logo-face)" opacity="0.16" />
      <path d="M20 3.2 6.6 8.1v11.4c0 7.9 5.3 14.4 13.4 17.3 8.1-2.9 13.4-9.4 13.4-17.3V8.1Z" fill="none" stroke="url(#soc-logo-face)" strokeWidth="2.2" strokeLinejoin="round" />
      <path d="M9.8 20.4h4.6l2.5-6 3.6 11.2 2.6-5.2h6.9" fill="none" stroke="#5fe4f7" strokeWidth="2.2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}
