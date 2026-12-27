import { NextRequest } from 'next/server';
import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { currentActor } from '@/lib/auth/actor';
import { recordAudit } from '@/lib/wazuh/audit-log';
import { RulesetError } from '@/lib/wazuh/ruleset';
import { applySuppression, cleanCorrelation, listSuppressions, planSuppression, SUPPRESSION_FILE, suppressionImpact, SuppressionConflict, type SuppressionTarget } from '@/lib/wazuh/noise-suppression';

export const dynamic = 'force-dynamic';

/**
 * Every noise suppression in place, so the Noise Analysis page can mark the rules already dealt
 * with and show whether the manager still needs a restart to load them. GET, so `view` on the
 * Ruleset module is enough.
 *
 * `?impact=1` adds the before-and-after figures. It is a separate ask because the restart watcher
 * polls this route every few seconds and has no use for an indexer query each time.
 */
export async function GET(request: NextRequest) {
  try {
    const list = await listSuppressions(request.nextUrl.searchParams.get('file') ?? SUPPRESSION_FILE);
    // The figures are an extra; losing the indexer must not take the list with it.
    const impact = request.nextUrl.searchParams.get('impact') === '1' ? await suppressionImpact(list).catch(() => []) : null;
    return jsonOk({ status: 'connected', ...list, ...(impact ? { impact } : {}) });
  } catch (error) {
    if (!(error instanceof RulesetError)) console.error('Listing noise suppressions failed', error);
    return jsonError(error instanceof RulesetError ? error.message : 'The suppressions could not be read', error instanceof RulesetError ? 400 : 502);
  }
}

/**
 * The Noise Analysis "suppress this rule" pipeline, in two steps over one route:
 *
 *   mode=preview   works out the edit to the noise rules file and returns both versions
 *   mode=apply     makes that same edit, if the file still looks the way the preview said
 *
 * It lives under /api/ruleset rather than /api/analysis because this writes to the ruleset: the
 * middleware gives a POST here only to a role with `edit` on the Ruleset module, while Noise
 * Analysis itself is a read-only page anyone with `analysis` can open.
 */
export async function POST(request: NextRequest) {
  const actor = await currentActor();
  let ruleId = '';
  let applying = false;
  try {
    // Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
    if (!request.headers.get('content-type')?.includes('application/json')) throw new RulesetError('Content-Type must be application/json');
    const body = (await request.json().catch(() => {
      throw new RulesetError('Invalid JSON body');
    })) as Record<string, unknown>;

    ruleId = String(body.ruleId ?? '').trim();
    if (!/^\d{1,8}$/.test(ruleId)) throw new RulesetError('ruleId must be the digits of a rule ID');
    const label = String(body.label ?? '').trim();
    if (!label) throw new RulesetError('label is required — it becomes the rule description');
    const count = Number(body.count);
    const preferredId = String(body.preferredId ?? '').trim();
    const file = String(body.file ?? '').trim();
    const target: SuppressionTarget = {
      ruleId,
      label,
      count: Number.isFinite(count) && count > 0 ? Math.round(count) : undefined,
      preferredId: /^\d{6}$/.test(preferredId) ? preferredId : undefined,
      // An unknown name is refused by planSuppression, which knows which files are yours.
      file: file || undefined,
      // Out-of-range numbers are brought back into what analysisd honours rather than refused:
      // the plan that comes back shows exactly what would be written, so nothing is silently odd.
      correlation: cleanCorrelation(body.correlation)
    };

    if (body.mode !== 'apply') return jsonOk({ status: 'connected', mode: 'preview', plan: await planSuppression(target) });
    applying = true;

    const fingerprint = String(body.fingerprint ?? '').trim();
    const result = await applySuppression({ ...target, fingerprint: fingerprint || undefined });
    if (result.written) {
      await recordAudit({
        actor,
        category: 'management',
        action: 'ruleset.suppress',
        summary: `${actor} suppressed rule ${ruleId} with child rule ${result.plan.childId} in ${result.plan.file}${
          result.plan.correlationId ? `, keeping rule ${result.plan.correlationId} to alert on ${result.plan.correlation?.frequency} from one source in ${result.plan.correlation?.timeframe}s` : ' and no companion alert'
        }${result.validation?.ok === false ? ' — the manager then reported an invalid configuration' : ''}`,
        target: result.plan.file,
        outcome: result.validation?.ok === false ? 'error' : 'ok',
        detail: { ruleId, childId: result.plan.childId, correlationId: result.plan.correlationId ?? 'none', placement: result.plan.placement, label, ...(result.validation?.ok === false ? { errors: result.validation.errors.slice(0, 5).join(' / ') } : {}) }
      });
    }
    return jsonOk({ status: 'connected', mode: 'apply', ...result });
  } catch (error) {
    // The file moved between the preview and the save: hand back the fresh plan, not just a refusal.
    if (error instanceof SuppressionConflict) {
      return jsonOk({ status: 'conflict', message: `Someone changed ${error.plan.file} since this preview was made. Check the new one before saving.`, plan: error.plan }, 409);
    }
    if (!(error instanceof RulesetError)) console.error('Noise suppression failed', error);
    // Only a refused save is worth an audit line; a preview changes nothing.
    if (applying) await recordAudit({
      actor,
      category: 'management',
      action: 'ruleset.suppress',
      summary: `${actor} tried to suppress rule ${ruleId || '(none given)'}, and it was refused`,
      target: ruleId,
      outcome: 'error',
      detail: { error: error instanceof Error ? error.message : 'unknown' }
    }).catch(() => undefined);
    return jsonError(error instanceof RulesetError ? error.message : error instanceof Error ? error.message : 'The rule could not be suppressed', error instanceof RulesetError ? 400 : 502);
  }
}
