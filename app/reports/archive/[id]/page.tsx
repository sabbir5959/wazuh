import { ArchivedReportPage } from '@/components/reports/archived-report-page';

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params;
  return <ArchivedReportPage id={id} />;
}
