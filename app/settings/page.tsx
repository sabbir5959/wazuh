import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function SettingsPage() {
  return (
    <ModulePlaceholder
      title="Settings"
      description="Platform configuration, branding, and operational settings."
      primaryLink={{ href: '/', label: 'Back to overview' }}
    />
  );
}
