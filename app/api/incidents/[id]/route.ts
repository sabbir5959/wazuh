import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getIncident, updateIncident } from '@/lib/wazuh/incident-store';
import { incidentErrorResponse, readJsonBody } from '../helpers';

type Context = { params: Promise<{ id: string }> };

export async function GET(_request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), incident: await getIncident(id) });
  } catch (error) {
    return incidentErrorResponse(error);
  }
}

export async function PATCH(request: NextRequest, { params }: Context) {
  try {
    const { id } = await params;
    return jsonOk({ status: 'connected', incident: await updateIncident(id, await readJsonBody(request)) });
  } catch (error) {
    return incidentErrorResponse(error);
  }
}
