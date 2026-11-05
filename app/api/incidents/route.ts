import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { createIncident, listIncidents } from '@/lib/wazuh/incident-store';
import { incidentErrorResponse, readJsonBody } from './helpers';

export const dynamic = 'force-dynamic';

export async function GET() {
  try {
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), incidents: await listIncidents() });
  } catch (error) {
    return incidentErrorResponse(error);
  }
}

export async function POST(request: NextRequest) {
  try {
    return jsonOk({ status: 'connected', incident: await createIncident(await readJsonBody(request)) }, 201);
  } catch (error) {
    return incidentErrorResponse(error);
  }
}
