import { jsonError, jsonOk } from '@/lib/wazuh/api-helpers';
import { RulesetError, validateConfiguration } from '@/lib/wazuh/ruleset';

export const dynamic = 'force-dynamic';

// Read-only: asks the manager whether what is on disk still parses. Safe for anyone who can see
// the ruleset, and the first thing to check after a save.
export async function GET() {
  try {
    return jsonOk({ status: 'connected', validation: await validateConfiguration() });
  } catch (error) {
    return jsonError(error instanceof RulesetError ? error.message : 'The manager could not be asked to check its configuration', error instanceof RulesetError ? 400 : 502);
  }
}
