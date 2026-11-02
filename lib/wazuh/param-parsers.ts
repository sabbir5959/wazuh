import type { AlertFilters } from './types';
import { normalizeFilters, normalizeSeverity, normalizeText } from './query-builder';
import { parseTimeWindow } from './time-window';
import type { NextRequest } from 'next/server';

export function parseAlertFilters(request: NextRequest): AlertFilters {
  const params = request.nextUrl.searchParams;
  return normalizeFilters({
    ...parseTimeWindow(params),
    severity: normalizeSeverity(params.get('severity')),
    product: normalizeText(params.get('product')),
    sourceIp: normalizeText(params.get('sourceIp')),
    destinationIp: normalizeText(params.get('destinationIp')),
    ruleId: normalizeText(params.get('ruleId')),
    agent: normalizeText(params.get('agent')),
    hostname: normalizeText(params.get('hostname')),
    username: normalizeText(params.get('username')),
    protocol: normalizeText(params.get('protocol')),
    eventCategory: normalizeText(params.get('eventCategory')),
    hash: normalizeText(params.get('hash')),
    domain: normalizeText(params.get('domain')),
    process: normalizeText(params.get('process')),
    eventType: normalizeText(params.get('eventType'))
  });
}

export function parsePage(request: NextRequest) {
  const params = request.nextUrl.searchParams;
  const page = Number(params.get('page') ?? '1');
  const pageSize = Number(params.get('pageSize') ?? '20');
  return {
    page: Number.isFinite(page) && page > 0 ? Math.floor(page) : 1,
    pageSize: Number.isFinite(pageSize) && pageSize > 0 ? Math.min(Math.floor(pageSize), 100) : 20
  };
}
