import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function ThreatIntelligencePage() {
  return (
    <ModulePlaceholder
      title="Threat Intelligence"
      description="Indicator and enrichment workspace for threat intelligence use cases."
      primaryLink={{ href: '/logs', label: 'Open related events' }}
    />
  );
}
