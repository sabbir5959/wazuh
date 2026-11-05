import { IncidentDetailPage } from '@/components/incidents/incident-detail-page';

export default async function IncidentDetailRoute({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <IncidentDetailPage id={id} />;
}
