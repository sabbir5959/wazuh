import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { ArchiveInputError, ArchiveNotFoundError } from '@/lib/wazuh/report-archive';
import { PlatformSettingsError } from '@/lib/wazuh/platform-settings';

// Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
export async function readJson(request: NextRequest): Promise<Record<string, unknown>> {
  if (!request.headers.get('content-type')?.includes('application/json')) throw new ArchiveInputError('Content-Type must be application/json');
  const body = await request.json().catch(() => { throw new ArchiveInputError('Invalid JSON body'); });
  if (!body || typeof body !== 'object' || Array.isArray(body)) throw new ArchiveInputError('Body must be a JSON object');
  return body as Record<string, unknown>;
}

export function archiveError(error: unknown, label: string) {
  if (error instanceof ArchiveInputError || error instanceof PlatformSettingsError) return jsonOk({ status: 'error', message: error.message }, 400);
  if (error instanceof ArchiveNotFoundError) return jsonOk({ status: 'error', message: error.message }, 404);
  console.error(`${label} error`, error);
  return jsonOk({ status: 'error', message: `${label} failed` }, 500);
}
