import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Code2,
  FolderOpen,
  Loader2,
  RefreshCw,
  Trash2,
} from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import { formatRuleCategoryLabel } from "../services/format";
import type {
  DataDirOpenTarget,
  UserRuleListDto,
  UserRuleMutationResultDto,
} from "../types/ipc";
import { RiskBadge } from "./RiskBadge";

export interface UserRulesPanelProps {
  /** Incrementing signal to reload user rules after an external save/mutation. */
  refreshSignal?: number;
  onRuleDeleted?: (result: UserRuleMutationResultDto) => void;
  onNotice?: (tone: "info" | "danger", message: string) => void;
}

export function UserRulesPanel({
  refreshSignal = 0,
  onRuleDeleted,
  onNotice,
}: UserRulesPanelProps) {
  const [data, setData] = useState<UserRuleListDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>({});
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const [deletingId, setDeletingId] = useState<string | null>(null);
  const [openingDir, setOpeningDir] = useState<DataDirOpenTarget | null>(null);
  const reqSeqRef = useRef(0);

  const loadRules = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listUserRules !== "function") {
      setError("当前运行桥接未提供个人规则列表接口。");
      return;
    }
    const seq = ++reqSeqRef.current;
    setLoading(true);
    setError(null);
    try {
      const res = await bridge.listUserRules();
      if (reqSeqRef.current === seq) {
        setData(res);
      }
    } catch (err: unknown) {
      if (reqSeqRef.current === seq) {
        setError(normalizeCommandError(err).message);
      }
    } finally {
      if (reqSeqRef.current === seq) {
        setLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    void loadRules();
  }, [loadRules, refreshSignal]);

  const handleOpenDir = async (target: DataDirOpenTarget, label: string) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.openDataDir !== "function") {
      onNotice?.("danger", "当前运行桥接不支持直接打开目录");
      return;
    }
    setOpeningDir(target);
    try {
      await bridge.openDataDir(target);
      onNotice?.("info", `已在资源管理器中打开${label}`);
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      onNotice?.("danger", `打开${label}失败：${norm.message}`);
    } finally {
      setOpeningDir(null);
    }
  };

  const handleConfirmDelete = async (ruleId: string) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.deleteUserRule !== "function") {
      onNotice?.("danger", "当前运行桥接不支持删除个人规则");
      return;
    }
    setDeletingId(ruleId);
    try {
      const res = await bridge.deleteUserRule(ruleId);
      setConfirmDeleteId(null);
      onRuleDeleted?.(res);
      onNotice?.(
        "info",
        res.file_removed
          ? `已删除个人规则 ${ruleId} 并移除规则文件，规则引擎已热重载。`
          : `已从多规则文件移除 ${ruleId}（同文件剩余 ${res.remaining_rules_in_file} 条），规则引擎已热重载。`,
      );
      await loadRules();
    } catch (err: unknown) {
      const norm = normalizeCommandError(err);
      onNotice?.("danger", `删除个人规则失败：${norm.message}`);
    } finally {
      setDeletingId(null);
    }
  };

  return (
    <div className="manage-panel" data-testid="user-rules-panel">
      <div className="manage-panel-bar">
        <div className="manage-panel-summary">
          <span className="mono" data-testid="user-rules-counts">
            内置规则 <strong>{data?.builtin_rule_count ?? "—"}</strong> 条 · 个人规则{" "}
            <strong>{data?.items.length ?? data?.user_rule_count ?? 0}</strong> 条
          </span>
          {data?.rules_dir && (
            <span className="detail-muted mono path-break">
              {data.rules_dir}
            </span>
          )}
        </div>

        <div className="action-row">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void handleOpenDir("user_rules_dir", "个人 rules/ 目录")}
            disabled={openingDir !== null}
            data-testid="btn-open-user-rules-dir"
          >
            <FolderOpen size={12} aria-hidden="true" />
            <span>打开 rules/ 目录</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void handleOpenDir("data_dir", "数据 data/ 目录")}
            disabled={openingDir !== null}
            data-testid="btn-open-data-dir"
          >
            <FolderOpen size={12} aria-hidden="true" />
            <span>打开 data/ 目录</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void loadRules()}
            disabled={loading}
            title="重新扫描个人 YAML 规则文件"
            data-testid="btn-refresh-user-rules"
          >
            <RefreshCw
              size={12}
              className={loading ? "spin" : ""}
              aria-hidden="true"
            />
            <span>刷新</span>
          </button>
        </div>
      </div>

      {error && (
        <div className="callout danger callout-compact" role="alert">
          <AlertTriangle size={14} aria-hidden="true" />
          <span>{error}</span>
        </div>
      )}

      {data && data.parse_warnings.length > 0 && (
        <div
          className="callout warn callout-compact"
          role="alert"
          data-testid="user-rules-parse-warnings"
        >
          <AlertTriangle size={14} aria-hidden="true" />
          <div className="callout-body">
            <strong>发现 {data.parse_warnings.length} 份损坏或未通过校验的个人 YAML 文件（不影响其它规则展示）：</strong>
            <ul className="manage-warning-list">
              {data.parse_warnings.map((warn, idx) => (
                <li key={idx} className="mono">
                  {warn}
                </li>
              ))}
            </ul>
          </div>
        </div>
      )}

      {loading && !data ? (
        <div className="empty-inline manage-empty" aria-busy="true">
          <Loader2 size={14} className="spin" aria-hidden="true" />
          <span>正在加载个人 YAML 规则…</span>
        </div>
      ) : !data || data.items.length === 0 ? (
        <div className="empty-inline manage-empty" data-testid="user-rules-empty">
          <Code2 size={15} aria-hidden="true" />
          <div>
            <strong>暂无个人自定义 YAML 规则</strong>
            <p className="detail-muted">
              直接打开{" "}
              <span className="mono">rules/</span> 目录放入自定义{" "}
              <span className="mono">.yaml</span> 文件即可热加载生效；内置开源规则受保护不可删除。
            </p>
          </div>
        </div>
      ) : (
        <div className="manage-card-list" data-testid="user-rules-list">
          {data.items.map((rule) => {
            const expanded = Boolean(expandedIds[rule.rule_id]);
            const confirming = confirmDeleteId === rule.rule_id;
            const deleting = deletingId === rule.rule_id;

            return (
              <div
                key={`${rule.file_path}:${rule.rule_id}`}
                className="manage-item-card manage-rule-card"
                data-testid={`user-rule-card-${rule.rule_id}`}
              >
                <div className="manage-rule-top">
                  <div className="manage-item-main">
                    <div className="manage-item-head">
                      <strong>{rule.name}</strong>
                      <RiskBadge state={rule.risk_level} />
                      <span className="meta-chip">
                        {formatRuleCategoryLabel(rule.category)}
                      </span>
                      <span className="meta-chip mono">{rule.rule_id}</span>
                      {rule.is_multi_rule_file && (
                        <span
                          className="meta-chip"
                          title="该文件包含多条规则，删除此条时将保留同文件其余规则"
                        >
                          多规则文件
                        </span>
                      )}
                    </div>
                    <div className="manage-rule-paths mono">
                      {rule.paths.map((p, idx) => (
                        <span key={idx} className="path-break">
                          {p}
                        </span>
                      ))}
                    </div>
                    <p className="manage-rule-summary">{rule.explain_summary}</p>
                    <div className="detail-muted mono">
                      来源文件：{rule.file_name}
                    </div>
                  </div>

                  <div className="manage-item-actions">
                    <button
                      type="button"
                      className="btn btn-sm"
                      onClick={() =>
                        setExpandedIds((prev) => ({
                          ...prev,
                          [rule.rule_id]: !prev[rule.rule_id],
                        }))
                      }
                      aria-expanded={expanded}
                      data-testid={`btn-toggle-yaml-${rule.rule_id}`}
                    >
                      {expanded ? (
                        <ChevronDown size={12} aria-hidden="true" />
                      ) : (
                        <ChevronRight size={12} aria-hidden="true" />
                      )}
                      <span>{expanded ? "收起 YAML" : "查看 YAML"}</span>
                    </button>

                    {!confirming ? (
                      <button
                        type="button"
                        className="btn btn-sm btn-danger-ghost"
                        onClick={() => setConfirmDeleteId(rule.rule_id)}
                        disabled={deletingId !== null}
                        data-testid={`btn-delete-user-rule-${rule.rule_id}`}
                      >
                        <Trash2 size={12} aria-hidden="true" />
                        <span>删除</span>
                      </button>
                    ) : (
                      <div
                        className="manage-inline-confirm"
                        data-testid={`confirm-delete-rule-${rule.rule_id}`}
                      >
                        <button
                          type="button"
                          className="btn btn-sm btn-danger"
                          onClick={() => void handleConfirmDelete(rule.rule_id)}
                          disabled={deleting}
                          data-testid={`btn-confirm-delete-rule-${rule.rule_id}`}
                        >
                          {deleting ? (
                            <Loader2
                              size={12}
                              className="spin"
                              aria-hidden="true"
                            />
                          ) : (
                            <Trash2 size={12} aria-hidden="true" />
                          )}
                          <span>{deleting ? "删除中…" : "确认删除"}</span>
                        </button>
                        <button
                          type="button"
                          className="btn btn-sm"
                          onClick={() => setConfirmDeleteId(null)}
                          disabled={deleting}
                        >
                          取消
                        </button>
                      </div>
                    )}
                  </div>
                </div>

                {expanded && (
                  <pre
                    className="code-preview manage-yaml-preview"
                    data-testid={`yaml-preview-${rule.rule_id}`}
                  >
                    {rule.raw_yaml}
                  </pre>
                )}
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}
