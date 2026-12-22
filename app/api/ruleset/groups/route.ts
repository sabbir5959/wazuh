import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { listRuleGroups, RulesetError } from '@/lib/wazuh/ruleset';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    return jsonOk({ status: 'connected', groups: await listRuleGroups() });
  } catch (error) {
    return jsonError(error instanceof RulesetError ? error.message : 'The rule groups could not be read', error instanceof RulesetError ? 400 : 502);
  }
}
