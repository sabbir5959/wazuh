import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';
import { CUSTOM_DIR, deleteFile, readFile, RULESET_KINDS, RulesetError, validateConfiguration, writeFile, type RulesetKind } from '@/lib/wazuh/ruleset';

export const dynamic = 'force-dynamic';

type Context = { params: Promise<{ kind: string; filename: string }> };

const MAX_BODY = 512 * 1024;

async function target(context: Context) {
  const { kind, filename } = await context.params;
  if (!RULESET_KINDS.includes(kind as RulesetKind)) throw new RulesetError('kind must be rules or decoders');
  return { kind: kind as RulesetKind, filename: decodeURIComponent(filename) };
}

const fail = (error: unknown, fallback: string) =>
  jsonError(error instanceof RulesetError ? error.message : error instanceof Error ? error.message : fallback, error instanceof RulesetError ? 400 : 502);

/** The XML of one file. `relativeDirname` picks the stock copy apart from your own. */
export async function GET(request: NextRequest, context: Context) {
  try {
    const { kind, filename } = await target(context);
    const xml = await readFile(kind, filename, request.nextUrl.searchParams.get('relativeDirname') ?? undefined);
    return jsonOk({ status: 'connected', kind, filename, xml });
  } catch (error) {
    return fail(error, 'The file could not be read');
  }
}

/**
 * Writes the file, then immediately asks the manager whether its configuration still parses. The
 * answer comes back with the save, so a broken rule file is visible straight away rather than at
 * the next restart — which is when analysisd would refuse to come up.
 */
export async function PUT(request: NextRequest, context: Context) {
  const actor = await currentActor();
  let filename = '';
  try {
    const parsed = await target(context);
    filename = parsed.filename;
    const body = await request.text();
    if (body.length > MAX_BODY) throw new RulesetError('A ruleset file must be 512 KB or smaller');
    const message = await writeFile(parsed.kind, filename, body);
    // A failure here only means the check could not be run; the file is already written.
    const validation = await validateConfiguration().catch((error) => ({ ok: false, errors: [error instanceof Error ? error.message : 'The check could not be run'] }));
    await recordAudit({
      actor,
      category: 'management',
      action: 'ruleset.write',
      summary: `${actor} saved ${CUSTOM_DIR[parsed.kind]}/${filename}${validation.ok ? '' : ' — the manager then reported an invalid configuration'}`,
      target: `${CUSTOM_DIR[parsed.kind]}/${filename}`,
      outcome: validation.ok ? 'ok' : 'error',
      detail: { bytes: body.length, ...(validation.ok ? {} : { errors: validation.errors.slice(0, 5).join(" / ") }) }
    });
    return jsonOk({ status: 'connected', message, validation });
  } catch (error) {
    await recordAudit({
      actor,
      category: 'management',
      action: 'ruleset.write',
      summary: `${actor} tried to save the ruleset file ${filename || '(unnamed)'}, and it was refused`,
      target: filename,
      outcome: 'error',
      detail: { error: error instanceof Error ? error.message : 'unknown' }
    });
    return fail(error, 'The file could not be saved');
  }
}

export async function DELETE(_request: NextRequest, context: Context) {
  const actor = await currentActor();
  let filename = '';
  try {
    const parsed = await target(context);
    filename = parsed.filename;
    const message = await deleteFile(parsed.kind, filename);
    const validation = await validateConfiguration().catch(() => ({ ok: true, errors: [] }));
    await recordAudit({
      actor,
      category: 'management',
      action: 'ruleset.delete',
      summary: `${actor} deleted ${CUSTOM_DIR[parsed.kind]}/${filename}`,
      target: `${CUSTOM_DIR[parsed.kind]}/${filename}`,
      outcome: 'ok'
    });
    return jsonOk({ status: 'connected', message, validation });
  } catch (error) {
    return fail(error, 'The file could not be deleted');
  }
}
