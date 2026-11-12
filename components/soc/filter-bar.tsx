type FilterField = {
  label: string;
  value: string;
  placeholder?: string;
  onChange: (value: string) => void;
  options?: Array<{ label: string; value: string }>;
};

export function FilterBar({ fields }: { fields: FilterField[] }) {
  return (
    <div className="grid grid-cols-2 gap-3 rounded-lg border border-white/10 bg-surface/90 p-3 shadow-panel sm:p-4 xl:grid-cols-4">
      {fields.map((field) => (
        <label key={field.label} className="min-w-0 space-y-2 text-sm text-slate-400">
          <span className="block ">{field.label}</span>
          {field.options ? (
            <select
              value={field.value}
              onChange={(event) => field.onChange(event.target.value)}
              className="w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none transition focus:border-brand-500/40"
            >
              {field.options.map((option) => (
                <option key={option.value} value={option.value}>
                  {option.label}
                </option>
              ))}
            </select>
          ) : (
            <input
              value={field.value}
              onChange={(event) => field.onChange(event.target.value)}
              placeholder={field.placeholder}
              className="w-full rounded-md border border-white/10 bg-slate-950/70 px-3 py-2.5 text-sm text-slate-100 outline-none transition placeholder:text-slate-600 focus:border-brand-500/40"
            />
          )}
        </label>
      ))}
    </div>
  );
}
