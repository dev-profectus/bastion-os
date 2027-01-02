import type { ReactNode } from "react";
import type { LucideIcon } from "lucide-react";
import type { AppRuntimeState } from "./types";

/** An app the owner may turn on and off. Each button only proposes: the owner still approves. */
export function OptionalApp({
  id,
  app,
  icon: Icon,
  text,
  logs,
  space,
  onPropose,
}: {
  id: string;
  /** Undefined when the box is older than the app. */
  app: AppRuntimeState | undefined;
  icon: LucideIcon;
  text: Record<"title" | "desc" | "hint" | "missing" | "enable" | "disable" | "restart", string>;
  /** The button that shows what the app wrote. */
  logs: ReactNode;
  /** What its files take on the disk. */
  space: ReactNode;
  onPropose: (action: string, params: Record<string, unknown>) => void;
}) {
  return (
    <div className="md:col-span-2 p-5 rounded-2xl bg-slate-900/80 border border-slate-800 flex items-center justify-between gap-4">
      <div className="space-y-1">
        <div className="flex items-center gap-2">
          <Icon className="w-4 h-4 text-emerald-400" />
          <h2 className="font-semibold">{text.title}</h2>
          {app && (
            <span
              className={`text-xs px-2.5 py-1 rounded-full font-medium ${
                app.status === "running"
                  ? "bg-emerald-500/15 text-emerald-300"
                  : app.status === "unhealthy"
                    ? "bg-rose-500/20 text-rose-300"
                    : "bg-slate-800 text-slate-400"
              }`}
            >
              {app.status}
            </span>
          )}
          {app && logs}
        </div>
        <p className="text-xs text-slate-400">{text.desc}</p>
        {space}
        {(!app || app.enabled) && (
          <p className="text-xs text-slate-400">{app ? text.hint : text.missing}</p>
        )}
      </div>
      {app && (
        <div className="flex gap-2 shrink-0">
          {app.enabled && (
            <button
              onClick={() => onPropose("app.restart", { app_id: id })}
              className="px-4 py-2 rounded-xl bg-slate-800 hover:bg-slate-700 text-xs font-medium"
            >
              {text.restart}
            </button>
          )}
          <button
            onClick={() => onPropose(app.enabled ? "app.disable" : "app.enable", { app_id: id })}
            className={`px-4 py-2 rounded-xl text-xs font-semibold ${
              app.enabled
                ? "bg-slate-800 hover:bg-slate-700"
                : "bg-emerald-500 hover:bg-emerald-400 text-slate-950"
            }`}
          >
            {app.enabled ? text.disable : text.enable}
          </button>
        </div>
      )}
    </div>
  );
}
