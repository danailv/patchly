import type { ComponentProps, ReactNode } from "react";

export function Button({ className = "", ...props }: ComponentProps<"button">) {
  return (
    <button
      type="button"
      className={`border-line-strong bg-raised text-ink hover:bg-line inline-flex h-9 items-center justify-center gap-2 rounded-md border px-3 font-medium ${className}`}
      {...props}
    />
  );
}

export function Panel({ title, children }: { title: string; children: ReactNode }) {
  return (
    <section className="border-line bg-surface h-full rounded-lg border p-4">
      <h2 className="text-ink-soft mb-3 text-xs font-medium">{title}</h2>
      {children}
    </section>
  );
}

export function Tag({ children }: { children: ReactNode }) {
  return (
    <span className="border-line text-ink-soft inline-flex items-center gap-1.5 rounded border px-1.5 py-0.5 text-xs">
      {children}
    </span>
  );
}
