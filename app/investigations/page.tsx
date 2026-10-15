import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function InvestigationsPage() {
  return (
    <ModulePlaceholder
      title="Investigations"
      description="Case investigation and analyst workflow landing page."
      primaryLink={{ href: '/threat-hunting', label: 'Open threat hunting' }}
    />
  );
}
