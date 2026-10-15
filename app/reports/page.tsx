import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function ReportsPage() {
  return (
    <ModulePlaceholder
      title="Reports"
      description="SOC reporting and export workspace."
      primaryLink={{ href: '/', label: 'Back to overview' }}
    />
  );
}
