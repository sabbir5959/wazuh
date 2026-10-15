import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function AnalysisNoisePage() {
  return (
    <ModulePlaceholder
      title="Noise Analysis"
      description="Noise suppression, repeated message clustering, and high-volume rule analysis."
      primaryLink={{ href: '/analysis/rules', label: 'Open rules' }}
    />
  );
}
