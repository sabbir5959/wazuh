import type { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { IncidentForbiddenError, IncidentInputError, IncidentNotFoundError } from '@/lib/wazuh/incident-store';

// Requiring a JSON content type makes browsers preflight cross-site writes, which this API never allows.
export async function readJsonBody(request: NextRequest): Promise<unknown> {
  if (!request.headers.get('content-type')?.includes('application/json')) throw new IncidentInputError('Content-Type must be application/json');
  try {
    return await request.json();
  } catch {
    throw new IncidentInputError('Invalid JSON body');
  }
}

export function incidentErrorResponse(error: unknown) {
  if (error instanceof IncidentInputError) return jsonOk({ status: 'error', message: error.message }, 400);
  if (error instanceof IncidentNotFoundError) return jsonOk({ status: 'error', message: error.message }, 404);
  // Allowed to edit incidents, but not this one's checklist: that is a 403, not bad input.
  if (error instanceof IncidentForbiddenError) return jsonOk({ status: 'error', message: error.message }, 403);
  console.error('Incident store error', error);
  return jsonOk({ status: 'error', message: 'Incident store unavailable' }, 500);
}
