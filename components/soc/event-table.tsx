type EventTableColumn<T> = {
  key: string;
  label: string;
  render: (row: T) => React.ReactNode;
  className?: string;
};

export function EventTable<T>({
  rows,
  columns,
  getRowKey,
  onRowClick,
  emptyMessage = 'No matching data.'
}: {
  rows: T[];
  columns: EventTableColumn<T>[];
  getRowKey: (row: T, index: number) => string;
  onRowClick?: (row: T) => void;
  emptyMessage?: string;
}) {
  return (
    <div className="overflow-hidden rounded-lg border border-white/10 bg-surface/90 shadow-panel">
      <div className="overflow-auto">
        <table className="min-w-full divide-y divide-white/10 text-sm">
          <thead className="bg-white/[0.03] text-slate-300">
            <tr>
              {columns.map((column) => (
                <th key={column.key} className={`px-4 py-3 text-left ${column.className ?? ''}`}>
                  {column.label}
                </th>
              ))}
            </tr>
          </thead>
          <tbody className="divide-y divide-white/10 text-slate-200">
            {rows.length > 0 ? rows.map((row, index) => (
              <tr key={getRowKey(row, index)} className={`align-top ${onRowClick ? 'cursor-pointer hover:bg-white/[0.03]' : ''}`} onClick={onRowClick ? () => onRowClick(row) : undefined}>
                {columns.map((column) => (
                  <td key={column.key} className={`px-4 py-3 ${column.className ?? ''}`}>
                    {column.render(row)}
                  </td>
                ))}
              </tr>
            )) : (
              <tr>
                <td className="px-4 py-8 text-center text-sm text-slate-400" colSpan={columns.length}>
                  {emptyMessage}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
    </div>
  );
}
