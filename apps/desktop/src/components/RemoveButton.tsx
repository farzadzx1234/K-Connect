import { useId, useRef, useState } from "react";
import { Trash2 } from "lucide-react";
import { useI18n } from "../lib/i18n";

export function RemoveButton({ label, compact, remove }: {
  label: string;
  compact?: boolean;
  remove: () => Promise<void>;
}) {
  const { t } = useI18n();
  const dialog = useRef<HTMLDialogElement>(null);
  const title = useId();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState("");

  async function confirm() {
    setBusy(true);
    try {
      await remove();
      dialog.current?.close();
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <>
      <button type="button" className={compact ? "btn btn-ghost btn-icon" : "btn btn-destructive"}
        aria-label={label} onClick={() => { setError(""); dialog.current?.showModal(); }}>
        <Trash2 size={15} />
        {!compact && <span>{t.remove}</span>}
      </button>
      <dialog ref={dialog} aria-labelledby={title} onCancel={(e) => { if (busy) e.preventDefault(); }}>
        <strong id={title}>{t.confirmRemoval}</strong>
        <p style={{ overflowWrap: "anywhere" }}>{label}</p>
        {error && <p role="alert">{error}</p>}
        <button type="button" className="btn btn-secondary" disabled={busy}
          onClick={() => dialog.current?.close()}>{t.cancel}</button>
        <button type="button" className="btn btn-destructive" disabled={busy}
          onClick={confirm}>{t.remove}</button>
      </dialog>
    </>
  );
}
