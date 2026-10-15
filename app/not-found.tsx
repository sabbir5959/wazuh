export default function NotFound() {
  return (
    <main className="flex min-h-screen items-center justify-center bg-slate-950 p-6 text-slate-100">
      <div className="rounded-md border border-white/10 bg-white/[0.03] p-8 text-center shadow-panel">
        <h1 className="text-2xl font-semibold text-white">Page not found</h1>
        <p className="mt-3 text-sm text-slate-400">The requested dashboard page does not exist.</p>
      </div>
    </main>
  );
}
