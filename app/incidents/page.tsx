import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function IncidentsPage() {
  return (
    <ModulePlaceholder
      title="Incidents"
      description="Incident tracking and SOC workflow management landing page."
      primaryLink={{ href: '/alerts', label: 'Review alerts' }}
    />
  );
}
