import { useState } from "react";
import { Download, KeyRound } from "lucide-react";

type Texts = Record<string, string>;

/** The key of the box, shown once, and what it takes to put it on paper. */
export function KitSheet(props: {
  t: Texts;
  recoveryKey: string;
  doneLabel: string;
  onPdf: () => void;
  onDone: () => void;
}) {
  const { t, recoveryKey, doneLabel, onPdf, onDone } = props;
  const [saved, setSaved] = useState(false);
  return (
    <>
      <div className="p-4 rounded-2xl bg-slate-950 border border-sky-500/40 text-center">
        <div className="text-xs text-sky-400 mb-1">RECOVERY KEY</div>
        <div className="font-mono text-lg font-bold tracking-wider text-white">{recoveryKey}</div>
      </div>
      <button
        onClick={onPdf}
        className="w-full py-3 rounded-xl bg-sky-500/20 hover:bg-sky-500/30 border border-sky-400/40 text-sky-200 font-medium text-sm flex items-center justify-center gap-2"
      >
        <Download className="w-4 h-4" /> {t.downloadPdf}
      </button>
      <label className="flex items-start gap-2.5 text-xs text-slate-300 cursor-pointer">
        <input
          type="checkbox"
          checked={saved}
          onChange={(e) => setSaved(e.target.checked)}
          className="mt-0.5 accent-emerald-500"
        />
        <span>{t.kitPrintedCheck}</span>
      </label>
      <button
        onClick={onDone}
        disabled={!saved}
        className="w-full py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-semibold text-sm"
      >
        {doneLabel}
      </button>
    </>
  );
}

const KEY_LENGTH = 24; // letters and digits of BSTN-XXXX-XXXX-XXXX-XXXX-XXXX

export function RecoverForm({ t, onRecover }: { t: Texts; onRecover: (key: string) => Promise<void> }) {
  const [key, setKey] = useState("");
  const [busy, setBusy] = useState(false);
  const complete = key.replace(/[^a-z0-9]/gi, "").length === KEY_LENGTH;

  const submit = async () => {
    setBusy(true);
    await onRecover(key);
    setBusy(false);
  };

  return (
    <form
      className="space-y-4"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <p className="text-xs text-slate-300">{t.recoverHint}</p>
      <label className="block text-xs text-slate-400">
        {t.recoverKeyLabel}
        <input
          value={key}
          onChange={(e) => setKey(e.target.value)}
          placeholder="BSTN-XXXX-XXXX-XXXX-XXXX-XXXX"
          autoComplete="off"
          spellCheck={false}
          className="mt-1 w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-slate-100 font-mono"
        />
      </label>
      <button
        type="submit"
        disabled={!complete || busy}
        className="w-full py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-semibold text-sm flex items-center justify-center gap-2"
      >
        <KeyRound className="w-4 h-4" /> {t.recoverBtn}
      </button>
    </form>
  );
}
