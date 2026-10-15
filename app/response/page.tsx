import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function ResponsePage() {
  return (
    <ModulePlaceholder
      title="Response Actions"
      description="Containment and response action workspace for the SOC team."
      primaryLink={{ href: '/incidents', label: 'Open incidents' }}
    />
  );
}
