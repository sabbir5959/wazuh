import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { listFiles, RULESET_KINDS, RulesetError, type RulesetKind } from '@/lib/wazuh/ruleset';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const kind = request.nextUrl.searchParams.get('kind') ?? 'rules';
  if (!RULESET_KINDS.includes(kind as RulesetKind)) return jsonError('kind must be rules or decoders', 400);
  try {
    return jsonOk({ status: 'connected', kind, files: await listFiles(kind as RulesetKind) });
  } catch (error) {
    return jsonError(error instanceof RulesetError ? error.message : 'The ruleset files could not be read', error instanceof RulesetError ? 400 : 502);
  }
}
