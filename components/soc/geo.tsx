"use client";

import { useMemo } from 'react';
import type { GeoInfo } from '@/lib/wazuh/geoip';
import { useApi } from './use-api';

type GeoPayload = { status: 'connected' | 'unavailable'; message: string; items: Record<string, GeoInfo> };

// Looks up every IP in one request; the result map is keyed by IP.
export function useGeo(ips: Array<string | null | undefined>) {
  const key = useMemo(() => Array.from(new Set(ips.filter((ip): ip is string => Boolean(ip)))).sort().join(','), [ips]);
  const geo = useApi<GeoPayload>(key ? `/api/geoip?ip=${encodeURIComponent(key)}` : null, 0);
  return { items: geo.data?.items ?? {}, available: geo.data?.status === 'connected', loading: geo.loading };
}

function flag(countryCode: string | null) {
  if (!countryCode || !/^[A-Z]{2}$/.test(countryCode)) return '';
  return String.fromCodePoint(...Array.from(countryCode).map((char) => 0x1f1e6 + char.charCodeAt(0) - 65));
}

export function geoPlace(geo: GeoInfo, full = false) {
  if (geo.scope === 'private') return 'Internal network';
  const parts = full ? [geo.city, geo.region, geo.country] : [geo.city, geo.countryCode ?? geo.country];
  return parts.filter(Boolean).join(', ');
}

// One-line "🇺🇸 Dallas, US · Akamai" label for tables and lists; renders nothing for unknown IPs.
export function GeoLabel({ geo, className = 'text-sm text-slate-500' }: { geo?: GeoInfo; className?: string }) {
  if (!geo) return null;
  const place = geoPlace(geo);
  if (!place && !geo.org) return null;
  return (
    <div className={`truncate font-sans ${className}`} title={[geoPlace(geo, true), geo.asn ? `AS${geo.asn} ${geo.org ?? ''}` : null].filter(Boolean).join(' · ')}>
      {flag(geo.countryCode)} {[place, geo.org].filter(Boolean).join(' · ')}
    </div>
  );
}

export function geoFields(geo: GeoInfo) {
  if (geo.scope === 'private') return [{ label: 'Location', value: 'Internal network (private IP)' }];
  return [
    { label: 'Country', value: geo.country ? `${flag(geo.countryCode)} ${geo.country}${geo.countryCode ? ` (${geo.countryCode})` : ''}` : 'Unknown' },
    { label: 'Region', value: geo.region ?? 'Unknown' },
    { label: 'City', value: geo.city ?? 'Unknown' },
    { label: 'Latitude / longitude', value: geo.latitude != null && geo.longitude != null ? `${geo.latitude}, ${geo.longitude}${geo.accuracyKm ? ` (±${geo.accuracyKm} km)` : ''}` : 'Unknown' },
    { label: 'ASN / organization', value: geo.asn ? `AS${geo.asn} · ${geo.org ?? 'Unknown'}` : 'Unknown' }
  ];
}

const IP_FIELD_PATHS: Array<{ label: string; path: string[] }> = [
  ...['source_address', 'srcip', 'src_ip'].map((field) => ({ label: 'Source', path: ['data', field] })),
  ...['destination_address', 'dstip', 'dst_ip'].map((field) => ({ label: 'Destination', path: ['data', field] }))
];

function pick(source: unknown, path: string[]) {
  let value = source;
  for (const key of path) value = value && typeof value === 'object' ? (value as Record<string, unknown>)[key] : undefined;
  return typeof value === 'string' ? value : null;
}

// Finds the source/destination IPs in a raw Wazuh event and shows where they are.
export function IpIntelligence({ rawEvent }: { rawEvent: unknown }) {
  const found = useMemo(() => {
    const seen = new Map<string, string>();
    for (const { label, path } of IP_FIELD_PATHS) {
      const ip = pick(rawEvent, path);
      if (ip && !seen.has(ip)) seen.set(ip, label);
    }
    return Array.from(seen, ([ip, label]) => ({ ip, label }));
  }, [rawEvent]);
  const geo = useGeo(found.map((row) => row.ip));

  if (found.length === 0) return null;
  return (
    <>
      {found.map(({ ip, label }) => {
        const info = geo.items[ip];
        return (
          <div key={ip} className="rounded-md border border-brand-500/20 bg-brand-500/[0.06] px-4 py-3">
            <div className="text-sm text-brand-300">{label} IP location · <span className="font-mono">{ip}</span></div>
            {info ? (
              <dl className="mt-2 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1 text-sm">
                {geoFields(info).map((field) => (
                  <div key={field.label} className="contents">
                    <dt className="text-slate-500">{field.label}</dt>
                    <dd className="text-slate-200">{field.value}</dd>
                  </div>
                ))}
              </dl>
            ) : (
              <div className="mt-1 text-sm text-slate-500">{geo.loading ? 'Looking up…' : geo.available ? 'No GeoIP data for this IP' : 'GeoIP database not available'}</div>
            )}
          </div>
        );
      })}
    </>
  );
}
