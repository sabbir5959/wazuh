import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { listDecoders, RulesetError } from '@/lib/wazuh/ruleset';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  try {
    const page = await listDecoders({
      search: params.get('search') ?? undefined,
      filename: params.get('filename') ?? undefined,
      relativeDirname: params.get('relativeDirname') ?? undefined,
      limit: Number(params.get('limit')) || undefined,
      offset: Number(params.get('offset')) || undefined
    });
    return jsonOk({ status: 'connected', ...page });
  } catch (error) {
    return jsonError(error instanceof RulesetError ? error.message : 'The decoders could not be read', error instanceof RulesetError ? 400 : 502);
  }
}
