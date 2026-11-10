import { readFile, stat } from 'node:fs/promises';
import path from 'node:path';
import { Reader, validate, type AsnResponse, type CityResponse } from 'maxmind';
import { classifyAnonymizer, loadAnonymizerLists, type Anonymizer } from './anonymizer';

export type GeoInfo = {
  ip: string;
  scope: 'public' | 'private';
  country: string | null;
  countryCode: string | null;
  region: string | null;
  city: string | null;
  latitude: number | null;
  longitude: number | null;
  accuracyKm: number | null;
  timezone: string | null;
  asn: number | null;
  org: string | null;
  anonymizer: Anonymizer | null;
};

export type GeoLookup = { available: boolean; anonymizerLists: Anonymizer[]; items: Record<string, GeoInfo> };

// geoipupdate writes here by default; override with GEOIP_DB_DIR for local development.
const DB_DIR = process.env.GEOIP_DB_DIR || '/usr/share/GeoIP';
// How often to re-check the .mmdb files on disk, so database updates are picked up without a restart.
const RECHECK_MS = 5 * 60 * 1000;

type Loaded<T extends CityResponse | AsnResponse> = { reader: Reader<T> | null; mtime: number; checkedAt: number };

const databases = {
  city: { file: 'GeoLite2-City.mmdb', state: { reader: null, mtime: 0, checkedAt: 0 } as Loaded<CityResponse> },
  asn: { file: 'GeoLite2-ASN.mmdb', state: { reader: null, mtime: 0, checkedAt: 0 } as Loaded<AsnResponse> }
};

async function load<T extends CityResponse | AsnResponse>(file: string, state: Loaded<T>) {
  const now = Date.now();
  if (now - state.checkedAt < RECHECK_MS) return state.reader;
  state.checkedAt = now;
  try {
    const filePath = path.join(DB_DIR, file);
    const { mtimeMs } = await stat(filePath);
    if (!state.reader || mtimeMs !== state.mtime) {
      state.reader = new Reader<T>(await readFile(filePath));
      state.mtime = mtimeMs;
    }
  } catch {
    // Keep serving the last good database if the file is mid-update; otherwise GeoIP is simply unavailable.
  }
  return state.reader;
}

// RFC 1918, loopback, link-local, CGNAT and IPv6 local ranges have no meaningful geography.
function isPrivate(ip: string) {
  if (ip.includes(':')) return /^(::1$|fe[89ab][0-9a-f]:|f[cd][0-9a-f]{2}:)/i.test(ip);
  const [a, b] = ip.split('.').map(Number);
  return a === 10 || a === 127 || a === 0 || (a === 172 && b >= 16 && b <= 31) || (a === 192 && b === 168) || (a === 169 && b === 254) || (a === 100 && b >= 64 && b <= 127);
}

function empty(ip: string, scope: GeoInfo['scope']): GeoInfo {
  return { ip, scope, country: null, countryCode: null, region: null, city: null, latitude: null, longitude: null, accuracyKm: null, timezone: null, asn: null, org: null, anonymizer: null };
}

export async function lookupIps(ips: string[]): Promise<GeoLookup> {
  const [city, asn, anonymizerLists] = await Promise.all([
    load(databases.city.file, databases.city.state),
    load(databases.asn.file, databases.asn.state),
    loadAnonymizerLists()
  ]);
  const items: Record<string, GeoInfo> = {};

  for (const raw of ips) {
    const ip = raw.trim();
    if (!ip || items[ip] || !validate(ip)) continue;
    if (isPrivate(ip)) {
      items[ip] = empty(ip, 'private');
      continue;
    }
    const info = empty(ip, 'public');
    const place = city?.get(ip);
    if (place) {
      info.country = place.country?.names.en ?? place.registered_country?.names.en ?? null;
      info.countryCode = place.country?.iso_code ?? place.registered_country?.iso_code ?? null;
      info.region = place.subdivisions?.[0]?.names.en ?? null;
      info.city = place.city?.names.en ?? null;
      info.latitude = place.location?.latitude ?? null;
      info.longitude = place.location?.longitude ?? null;
      info.accuracyKm = place.location?.accuracy_radius ?? null;
      info.timezone = place.location?.time_zone ?? null;
    }
    const network = asn?.get(ip);
    if (network) {
      info.asn = network.autonomous_system_number ?? null;
      info.org = network.autonomous_system_organization ?? null;
    }
    info.anonymizer = classifyAnonymizer(ip);
    items[ip] = info;
  }

  return { available: Boolean(city || asn), anonymizerLists, items };
}

// For the Settings page: which GeoLite2 databases are on disk and when they were last updated.
export async function geoipDatabases() {
  return Promise.all(
    Object.values(databases).map(async ({ file }) => {
      try {
        const { mtime } = await stat(path.join(DB_DIR, file));
        return { file, present: true, updatedAt: mtime.toISOString() };
      } catch {
        return { file, present: false, updatedAt: null };
      }
    })
  );
}
