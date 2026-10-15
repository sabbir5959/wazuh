import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function AnalysisRulesPage() {
  return (
    <ModulePlaceholder
      title="Rules"
      description="Rule analysis, tuning, and alerting effectiveness workspace."
      primaryLink={{ href: '/logs', label: 'Open alerts' }}
    />
  );
}
