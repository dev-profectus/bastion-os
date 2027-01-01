import { useEffect, useState } from "react";
import { Monitor } from "lucide-react";
import { isInviteCode, type Invitation } from "./api";
import type { copy } from "./i18n";
import { fingerprintOf } from "./trust";

type Texts = (typeof copy)["pt"];

const POLL_MS = 5000;
const primary =
  "w-full py-3 rounded-xl bg-emerald-500 hover:bg-emerald-400 disabled:opacity-40 text-slate-950 font-semibold text-sm";

/** On the paired computer: the code to type on the other one, for as long as it works. */
export function InviteCode({
  t,
  invitation,
  onRefresh,
  onEnd,
}: {
  t: Texts;
  invitation: Invitation;
  /** The request of the other computer comes with the state of the box. */
  onRefresh: () => void;
  onEnd: () => void;
}) {
  useEffect(() => {
    const poll = setInterval(onRefresh, POLL_MS);
    const end = setTimeout(onEnd, invitation.seconds * 1000);
    return () => {
      clearInterval(poll);
      clearTimeout(end);
    };
    // Counted from when the code came, whatever is drawn again meanwhile.
  }, [invitation]);

  return (
    <div role="status" className="p-4 rounded-xl bg-slate-950/60 border border-emerald-500/40 space-y-2">
      <p className="text-xs text-slate-300">{t.inviteHow}</p>
      <p className="text-2xl font-mono font-semibold tracking-wider text-emerald-300 select-all">
        {invitation.code}
      </p>
      <p className="text-xs text-slate-400">{t.inviteNext}</p>
    </div>
  );
}

/** On a computer without access to a box that it already knows. */
export function JoinForm({ t, onJoin }: { t: Texts; onJoin: (code: string) => Promise<void> }) {
  const [code, setCode] = useState("");
  const [busy, setBusy] = useState(false);
  const submit = async () => {
    setBusy(true);
    await onJoin(code);
    setBusy(false);
  };
  return (
    <form
      className="space-y-3"
      onSubmit={(e) => {
        e.preventDefault();
        void submit();
      }}
    >
      <label className="block text-xs text-slate-400">
        {t.joinLabel}
        <input
          value={code}
          onChange={(e) => setCode(e.target.value)}
          placeholder="ADD-XXXX-XXXX"
          autoComplete="off"
          spellCheck={false}
          className="mt-1 w-full px-3.5 py-2.5 rounded-xl bg-slate-950 border border-slate-800 text-sm text-slate-100 font-mono"
        />
      </label>
      <button type="submit" disabled={!isInviteCode(code) || busy} className={primary}>
        {t.joinBtn}
      </button>
    </form>
  );
}

/** On the new computer, until the paired one decides. */
export function JoinWaiting({
  t,
  myKey,
  asking,
  error,
  onRefresh,
  onLeave,
}: {
  t: Texts;
  myKey: string;
  /** Why the box could not be asked how it went. */
  error: string | null;
  /** False once the request is gone without an answer that lets this computer in. */
  asking: boolean;
  onRefresh: () => void;
  onLeave: () => void;
}) {
  useEffect(() => {
    if (!asking) return;
    const poll = setInterval(onRefresh, POLL_MS);
    return () => clearInterval(poll);
  }, [asking]);

  return (
    <div className="min-h-screen bg-slate-950 flex items-center justify-center p-6">
      <div className="w-full max-w-xl bg-slate-900/90 border border-slate-800 rounded-3xl p-8 space-y-4">
        <h1 className="text-xl font-semibold flex items-center gap-3">
          <Monitor aria-hidden className="w-6 h-6 text-emerald-400" />
          {asking ? t.joinWaiting : t.joinOver}
        </h1>
        {error && (
          <p role="alert" className="text-sm text-rose-300">
            {error}
          </p>
        )}
        {asking ? (
          <>
            <p className="text-sm text-slate-300">{t.joinCompare}</p>
            <p className="text-2xl font-mono font-semibold tracking-wider text-emerald-300">
              {fingerprintOf(myKey)}
            </p>
            <button onClick={onLeave} className="w-full text-xs text-slate-400 hover:underline">
              {t.joinStop}
            </button>
          </>
        ) : (
          <>
            <p className="text-sm text-slate-300">{t.joinOverWhy}</p>
            <button onClick={onLeave} className={primary}>
              {t.joinLeave}
            </button>
          </>
        )}
      </div>
    </div>
  );
}
