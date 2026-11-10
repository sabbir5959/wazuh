import { NextRequest } from 'next/server';
import { jsonOk } from '@/lib/wazuh/api-helpers';
import { getRuleDetail } from '@/lib/wazuh/rule-analytics';
import { parseTimeWindow } from '@/lib/wazuh/time-window';

export const dynamic = 'force-dynamic';

export async function GET(request: NextRequest, { params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  if (!/^\d{1,10}$/.test(id)) return jsonOk({ status: 'error', message: 'Invalid rule ID' }, 400);
  try {
    const detail = await getRuleDetail(id, parseTimeWindow(request.nextUrl.searchParams));
    return jsonOk({ status: 'connected', updatedAt: new Date().toISOString(), detail });
  } catch (error) {
    console.error('Rule detail error', error);
    return jsonOk({ status: 'error', message: 'Unable to load this rule' }, 500);
  }
}
