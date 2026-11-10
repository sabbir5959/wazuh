import type { NextRequest } from 'next/server';
import { normalizeText } from './query-builder';
import { parseAlertFilters, parsePage } from './param-parsers';
import type { AlertFilters } from './types';

export type ModuleBaseFilters = AlertFilters & {
  page: number;
  pageSize: number;
};

export function parseModuleBaseFilters(request: NextRequest): ModuleBaseFilters {
  const filters = parseAlertFilters(request);
  const { page, pageSize } = parsePage(request);

  return {
    ...filters,
    page,
    pageSize
  };
}

export function parseFimFilters(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  return {
    ...parseModuleBaseFilters(request),
    action: normalizeText(params.get('action')),
    path: normalizeText(params.get('path')),
    user: normalizeText(params.get('user'))
  };
}

export function parseMitreFilters(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  return {
    ...parseModuleBaseFilters(request),
    tactic: normalizeText(params.get('tactic')),
    technique: normalizeText(params.get('technique')),
    techniqueId: normalizeText(params.get('techniqueId')),
    excludeRules: (params.get('excludeRules') ?? '').split(',').map((value) => value.trim()).filter((value) => /^\d{1,10}$/.test(value)).slice(0, 20)
  };
}

export function parseVulnerabilityFilters(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  return {
    ...parseModuleBaseFilters(request),
    cve: normalizeText(params.get('cve')),
    package: normalizeText(params.get('package')),
    os: normalizeText(params.get('os')),
    status: normalizeText(params.get('status'))
  };
}
