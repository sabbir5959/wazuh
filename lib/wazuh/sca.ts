import { isManagerConfigured, requestManager } from './manager-client';

// Security Configuration Assessment: how hardened the machines actually are, against CIS-style
// benchmarks. This is the other half of compliance — the Compliance page shows what *happened*
// (alerts tagged with a requirement), SCA shows what is *configured wrong* right now and how to fix
// it, with the remediation text Wazuh ships with each check.
//
// The Wazuh API has no fleet-wide SCA endpoint: scan results live per agent at /sca/{agent_id}.
// So this walks the agents (a few at a time) and rolls the numbers up itself.

type ApiList<T> = { data?: { affected_items?: T[]; total_affected_items?: number } };

type RawPolicy = {
  policy_id?: string;
  name?: string;
  description?: string;
  references?: string;
  pass?: number;
  fail?: number;
  invalid?: number;
  total_checks?: number;
  score?: number;
  end_scan?: string;
  start_scan?: string;
};

type RawAgent = { id?: string; name?: string; os?: { name?: string; version?: string }; status?: string };

type RawCheck = {
  id?: number | string;
  title?: string;
  description?: string;
  rationale?: string;
  remediation?: string;
  result?: string;
  reason?: string;
  condition?: string;
  command?: string | string[];
  compliance?: Array<{ key?: string; value?: string }>;
  rules?: Array<{ rule?: string; type?: string }>;
};

export type ScaPolicyRow = {
  policyId: string;
  name: string;
  description: string;
  references: string;
  /** Agents that have a result for this policy. */
  agents: number;
  passed: number;
  failed: number;
  /** Checks Wazuh could not evaluate (missing file, unsupported platform). */
  invalid: number;
  totalChecks: number;
  /** passed / (passed + failed), over every agent running the policy. */
  score: number;
  lastScan: string | null;
  /** The machine with the most failures on this policy — where to start. */
  worstAgent: { agentId: string; name: string; failed: number; score: number } | null;
};

export type ScaAgentRow = {
  agentId: string;
  name: string;
  os: string;
  policies: Array<{ policyId: string; name: string; passed: number; failed: number; invalid: number; score: number; lastScan: string | null }>;
  passed: number;
  failed: number;
  invalid: number;
  score: number;
  lastScan: string | null;
};

export type ScaOverview = {
  status: 'connected' | 'demo' | 'error';
  message?: string;
  updatedAt: string;
  /** Agents that returned at least one SCA result. */
  agentsScanned: number;
  /** Agents we asked (active agents, capped). */
  agentsChecked: number;
  /** Every registered agent, so the page can say how much of the fleet is covered. */
  agentsTotal: number;
  passed: number;
  failed: number;
  invalid: number;
  score: number;
  lastScan: string | null;
  policies: ScaPolicyRow[];
  agents: ScaAgentRow[];
};

export type ScaCheck = {
  id: string;
  title: string;
  description: string;
  rationale: string;
  remediation: string;
  result: 'passed' | 'failed' | 'not applicable';
  reason: string | null;
  /** Requirement tags the check carries, e.g. pci_dss 2.2.4 — the bridge to the Compliance page. */
  compliance: Array<{ key: string; value: string }>;
  command: string[];
};

export type ScaChecksResult = {
  agentId: string;
  agentName: string;
  policyId: string;
  policyName: string;
  counts: { passed: number; failed: number; notApplicable: number };
  checks: ScaCheck[];
};

/** Agents asked per sweep, and how many requests run at once. Keeps a big fleet from stalling a page. */
const AGENT_CAP = 200;
const CONCURRENCY = 6;

const text = (value: unknown) => (typeof value === 'string' ? value.trim() : '');
const count = (value: unknown) => (typeof value === 'number' && Number.isFinite(value) ? value : 0);

/** Wazuh's own formula: invalid checks are excluded, so a policy of all-invalid checks scores 0. */
export function scoreOf(passed: number, failed: number) {
  const total = passed + failed;
  return total > 0 ? Math.round((passed / total) * 100) : 0;
}

const later = (a: string | null, b: string | null) => {
  if (!a) return b;
  if (!b) return a;
  return Date.parse(a) >= Date.parse(b) ? a : b;
};

async function mapLimit<T, R>(items: T[], limit: number, worker: (item: T) => Promise<R>): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let next = 0;
  const runners = Array.from({ length: Math.min(limit, items.length) }, async () => {
    while (next < items.length) {
      const index = next++;
      results[index] = await worker(items[index]);
    }
  });
  await Promise.all(runners);
  return results;
}

function demo(message = 'Demo / Not Connected'): ScaOverview {
  return {
    status: 'demo',
    message,
    updatedAt: new Date().toISOString(),
    agentsScanned: 0,
    agentsChecked: 0,
    agentsTotal: 0,
    passed: 0,
    failed: 0,
    invalid: 0,
    score: 0,
    lastScan: null,
    policies: [],
    agents: []
  };
}

async function listActiveAgents(): Promise<{ agents: RawAgent[]; total: number }> {
  const pageSize = 500;
  const agents: RawAgent[] = [];
  let total = 0;

  do {
    const response = await requestManager<ApiList<RawAgent>>(
      `/agents?status=active&limit=${pageSize}&offset=${agents.length}&select=id,name,os.name,os.version,status&sort=%2Bid`
    );
    const page = response.data.data?.affected_items ?? [];
    total = response.data.data?.total_affected_items ?? agents.length + page.length;
    agents.push(...page);
    if (page.length === 0) break;
  } while (agents.length < total && agents.length < AGENT_CAP);

  return { agents: agents.slice(0, AGENT_CAP), total };
}

async function registeredAgentCount(): Promise<number> {
  try {
    const response = await requestManager<ApiList<RawAgent>>('/agents?limit=1&select=id');
    return response.data.data?.total_affected_items ?? 0;
  } catch {
    return 0;
  }
}

export async function getScaOverview(): Promise<ScaOverview> {
  if (!isManagerConfigured()) return demo();

  const [{ agents: fleet, total: activeTotal }, agentsTotal] = await Promise.all([listActiveAgents(), registeredAgentCount()]);

  // One /sca call per agent. An agent with the SCA module off answers 404 or an empty list; that is
  // normal, not an error, so a single failing agent must not take the whole page down.
  const perAgent = await mapLimit(fleet, CONCURRENCY, async (agent) => {
    const agentId = text(agent.id);
    if (!agentId) return null;
    try {
      const response = await requestManager<ApiList<RawPolicy>>(`/sca/${encodeURIComponent(agentId)}?limit=100`);
      return { agent, policies: response.data.data?.affected_items ?? [] };
    } catch {
      return { agent, policies: [] as RawPolicy[] };
    }
  });

  const policyMap = new Map<string, ScaPolicyRow>();
  const agentRows: ScaAgentRow[] = [];
  let passed = 0;
  let failed = 0;
  let invalid = 0;
  let lastScan: string | null = null;

  for (const entry of perAgent) {
    if (!entry || entry.policies.length === 0) continue;
    const agentId = text(entry.agent.id);
    const agentName = text(entry.agent.name) || agentId;
    const os = [text(entry.agent.os?.name), text(entry.agent.os?.version)].filter(Boolean).join(' ');

    const policies = entry.policies.map((policy) => {
      const policyId = text(policy.policy_id) || 'unknown';
      const policyPassed = count(policy.pass);
      const policyFailed = count(policy.fail);
      const policyInvalid = count(policy.invalid);
      const scan = text(policy.end_scan) || text(policy.start_scan) || null;

      // Fleet totals.
      passed += policyPassed;
      failed += policyFailed;
      invalid += policyInvalid;
      lastScan = later(lastScan, scan);

      const rollup = policyMap.get(policyId) ?? {
        policyId,
        name: text(policy.name) || policyId,
        description: text(policy.description),
        references: text(policy.references),
        agents: 0,
        passed: 0,
        failed: 0,
        invalid: 0,
        totalChecks: 0,
        score: 0,
        lastScan: null,
        worstAgent: null
      };
      rollup.agents += 1;
      rollup.passed += policyPassed;
      rollup.failed += policyFailed;
      rollup.invalid += policyInvalid;
      rollup.totalChecks = Math.max(rollup.totalChecks, count(policy.total_checks));
      rollup.lastScan = later(rollup.lastScan, scan);
      if (!rollup.worstAgent || policyFailed > rollup.worstAgent.failed) {
        rollup.worstAgent = { agentId, name: agentName, failed: policyFailed, score: scoreOf(policyPassed, policyFailed) };
      }
      policyMap.set(policyId, rollup);

      return {
        policyId,
        name: text(policy.name) || policyId,
        passed: policyPassed,
        failed: policyFailed,
        invalid: policyInvalid,
        score: scoreOf(policyPassed, policyFailed),
        lastScan: scan
      };
    });

    const agentPassed = policies.reduce((sum, policy) => sum + policy.passed, 0);
    const agentFailed = policies.reduce((sum, policy) => sum + policy.failed, 0);

    agentRows.push({
      agentId,
      name: agentName,
      os,
      policies: policies.sort((a, b) => a.score - b.score),
      passed: agentPassed,
      failed: agentFailed,
      invalid: policies.reduce((sum, policy) => sum + policy.invalid, 0),
      score: scoreOf(agentPassed, agentFailed),
      lastScan: policies.reduce<string | null>((newest, policy) => later(newest, policy.lastScan), null)
    });
  }

  const policies = [...policyMap.values()].map((policy) => ({ ...policy, score: scoreOf(policy.passed, policy.failed) }));
  policies.sort((a, b) => b.failed - a.failed);
  // Worst first: that is the work queue.
  agentRows.sort((a, b) => a.score - b.score || b.failed - a.failed);

  return {
    status: 'connected',
    updatedAt: new Date().toISOString(),
    agentsScanned: agentRows.length,
    agentsChecked: fleet.length,
    agentsTotal: Math.max(agentsTotal, activeTotal, fleet.length),
    passed,
    failed,
    invalid,
    score: scoreOf(passed, failed),
    lastScan,
    policies,
    agents: agentRows
  };
}

function normaliseResult(value: string, reason: string): ScaCheck['result'] {
  const result = value.toLowerCase();
  if (result === 'passed' || result === 'pass') return 'passed';
  if (result === 'failed' || result === 'fail') return 'failed';
  // Wazuh leaves `result` empty and fills `reason` when a check could not run on this platform.
  if (!result && reason) return 'not applicable';
  return 'not applicable';
}

/** Every check of one policy on one machine, with the remediation text. */
export async function getScaChecks(agentId: string, policyId: string): Promise<ScaChecksResult> {
  const [checksResponse, policiesResponse, agentResponse] = await Promise.all([
    requestManager<ApiList<RawCheck>>(`/sca/${encodeURIComponent(agentId)}/checks/${encodeURIComponent(policyId)}?limit=2000`),
    requestManager<ApiList<RawPolicy>>(`/sca/${encodeURIComponent(agentId)}?limit=100`),
    requestManager<ApiList<RawAgent>>(`/agents?agents_list=${encodeURIComponent(agentId)}&limit=1&select=id,name`).catch(() => null)
  ]);

  const checks: ScaCheck[] = (checksResponse.data.data?.affected_items ?? []).map((check) => {
    const reason = text(check.reason);
    const command = Array.isArray(check.command) ? check.command.map(text).filter(Boolean) : [text(check.command)].filter(Boolean);
    return {
      id: String(check.id ?? ''),
      title: text(check.title) || `Check ${check.id ?? ''}`,
      description: text(check.description),
      rationale: text(check.rationale),
      remediation: text(check.remediation),
      result: normaliseResult(text(check.result), reason),
      reason: reason || null,
      compliance: (check.compliance ?? [])
        .map((item) => ({ key: text(item.key), value: text(item.value) }))
        .filter((item) => item.key && item.value),
      command
    };
  });

  const policy = (policiesResponse.data.data?.affected_items ?? []).find((item) => text(item.policy_id) === policyId);
  const agentName = text(agentResponse?.data.data?.affected_items?.[0]?.name) || agentId;

  return {
    agentId,
    agentName,
    policyId,
    policyName: text(policy?.name) || policyId,
    counts: {
      passed: checks.filter((check) => check.result === 'passed').length,
      failed: checks.filter((check) => check.result === 'failed').length,
      notApplicable: checks.filter((check) => check.result === 'not applicable').length
    },
    // Failures first — nobody opens this page to read what already passes.
    checks: checks.sort((a, b) => Number(b.result === 'failed') - Number(a.result === 'failed') || a.title.localeCompare(b.title))
  };
}
