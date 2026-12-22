import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { listRules, RulesetError } from '@/lib/wazuh/ruleset';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  try {
    const page = await listRules({
      search: params.get('search') ?? undefined,
      group: params.get('group') ?? undefined,
      level: params.get('level') ?? undefined,
      filename: params.get('filename') ?? undefined,
      relativeDirname: params.get('relativeDirname') ?? undefined,
      limit: Number(params.get('limit')) || undefined,
      offset: Number(params.get('offset')) || undefined
    });
    return jsonOk({ status: 'connected', ...page });
  } catch (error) {
    return jsonError(error instanceof RulesetError ? error.message : 'The rules could not be read', error instanceof RulesetError ? 400 : 502);
  }
}
