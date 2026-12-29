import { AlertTriangle, CheckCircle2, X } from "lucide-react";
import type { ActionFeedbackNotice } from "../hooks/useRowActionController";

export interface ActionFeedbackToastProps {
  notice: ActionFeedbackNotice | null;
  onDismiss: () => void;
}

export function ActionFeedbackToast({
  notice,
  onDismiss,
}: ActionFeedbackToastProps) {
  if (!notice) return null;
  const isDanger = notice.tone === "danger";
  return (
    <div
      className={`action-feedback-toast ${isDanger ? "is-danger" : "is-info"}`}
      role={isDanger ? "alert" : "status"}
      aria-live={isDanger ? "assertive" : "polite"}
      data-testid="action-feedback-toast"
    >
      {isDanger ? (
        <AlertTriangle size={14} aria-hidden="true" />
      ) : (
        <CheckCircle2 size={14} aria-hidden="true" />
      )}
      <span className="action-feedback-toast-text" title={notice.message}>
        {notice.message}
      </span>
      <button
        type="button"
        className="icon-btn"
        aria-label="关闭提示"
        onClick={onDismiss}
        data-testid="btn-dismiss-action-toast"
      >
        <X size={12} aria-hidden="true" />
      </button>
    </div>
  );
}
