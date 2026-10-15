import { ModulePlaceholder } from '@/components/soc/module-placeholder';

export default function NotificationsPage() {
  return (
    <ModulePlaceholder
      title="Notifications"
      description="Alerting, delivery, and notification workflow landing page."
      primaryLink={{ href: '/settings', label: 'Open settings' }}
    />
  );
}
