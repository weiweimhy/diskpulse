import {
  AlertTriangle,
  ArrowDown,
  ArrowUp,
  BookOpen,
  Check,
  ClipboardCopy,
  Code2,
  Edit3,
  FileInput,
  Loader2,
  Play,
  Plus,
  RefreshCw,
  Save,
  ShieldCheck,
  Trash2,
  X,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useRef, useState } from "react";
import { getDesktopBridge, normalizeCommandError } from "../services/bridge";
import type {
  InspectorPlanLaunchRef,
  PlaybookRecipeKind,
  UserPlaybookDefinitionDto,
  UserPlaybookEntryDto,
  UserPlaybookListDto,
  VolumeDriveInfo,
} from "../types/ipc";

const PLAYBOOK_RECIPE_OPTIONS: ReadonlyArray<{
  value: PlaybookRecipeKind;
  label: string;
  hint: string;
}> = [
  {
    value: "software_safe_cache",
    label: "安全缓存清理（software_safe_cache）",
    hint: "支持 clean_mode=quarantine 与 categories 过滤",
  },
  {
    value: "dormant_project_artifacts",
    label: "休眠构建产物隔离（dormant_project_artifacts）",
    hint: "支持 ecosystems 与 min_dormant_days（仅隔离区）",
  },
  {
    value: "docker_wsl_slim",
    label: "Docker / WSL 瘦身（docker_wsl_slim）",
    hint: "走真实用户态探测与 WSL 停机门禁",
  },
  {
    value: "wof_in_place_compress",
    label: "WOF 原地透明压缩（wof_in_place_compress）",
    hint: "按卷能力与抽样校验，支持台账一键撤销",
  },
  {
    value: "onedrive_dehydrate",
    label: "OneDrive 官方脱水（onedrive_dehydrate）",
    hint: "严格逐文件 IN_SYNC 硬门禁",
  },
  {
    value: "im_cold_media_archive",
    label: "微信 / QQ 冷媒体归档（im_cold_media_archive）",
    hint: "仅白名单媒体子树，严禁触碰聊天 .db",
  },
  {
    value: "version_family_quarantine",
    label: "多版本旧版本隔离（version_family_quarantine）",
    hint: "多信号活跃版本硬保护，旧版仅隔离",
  },
  {
    value: "duplicate_quarantine",
    label: "重复文件隔离回收（duplicate_quarantine）",
    hint: "每组必留 ≥1 主本，禁自动硬链接合并",
  },
];

const PLAYBOOK_ID_REGEX = /^[a-zA-Z0-9][a-zA-Z0-9._-]{0,63}$/;
const MAX_PLAYBOOK_STEPS = 16;

interface DraftStepRow {
  uid: string;
  step_id: string;
  recipe_kind: PlaybookRecipeKind;
  enabled_by_default: boolean;
  min_dormant_days: string;
  min_age_days: string;
  categories_text: string;
  ecosystems_text: string;
  clean_mode: "quarantine" | "direct_delete";
}

function makeDefaultStep(idx: number): DraftStepRow {
  return {
    uid: `step-uid-${Date.now()}-${idx}`,
    step_id: `step-${idx}`,
    recipe_kind: "software_safe_cache",
    enabled_by_default: true,
    min_dormant_days: "60",
    min_age_days: "30",
    categories_text: "dev, ai",
    ecosystems_text: "cargo, node",
    clean_mode: "quarantine",
  };
}

function entryToDraftSteps(def: UserPlaybookDefinitionDto): DraftStepRow[] {
  return def.steps.map((s, idx) => {
    const params = s.params ?? {};
    const cats = Array.isArray(params.categories)
      ? params.categories.map(String).join(", ")
      : "";
    const ecos = Array.isArray(params.ecosystems)
      ? params.ecosystems.map(String).join(", ")
      : "";
    return {
      uid: `edit-${idx}-${s.step_id}`,
      step_id: s.step_id,
      recipe_kind: s.recipe_kind,
      enabled_by_default: s.enabled_by_default ?? true,
      min_dormant_days: String(params.min_dormant_days ?? 60),
      min_age_days: String(params.min_age_days ?? 30),
      categories_text: cats,
      ecosystems_text: ecos,
      clean_mode:
        params.clean_mode === "direct_delete" ? "direct_delete" : "quarantine",
    };
  });
}

function buildStepParams(row: DraftStepRow): Record<string, unknown> {
  if (row.recipe_kind === "software_safe_cache") {
    const categories = row.categories_text
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    return {
      clean_mode: row.clean_mode,
      ...(categories.length > 0 ? { categories } : {}),
    };
  }
  if (row.recipe_kind === "dormant_project_artifacts") {
    const ecosystems = row.ecosystems_text
      .split(",")
      .map((s) => s.trim())
      .filter(Boolean);
    const days = Number.parseInt(row.min_dormant_days.trim(), 10);
    return {
      ...(ecosystems.length > 0 ? { ecosystems } : {}),
      ...(Number.isFinite(days) && days > 0 ? { min_dormant_days: days } : {}),
    };
  }
  if (
    row.recipe_kind === "onedrive_dehydrate" ||
    row.recipe_kind === "im_cold_media_archive"
  ) {
    const days = Number.parseInt(row.min_age_days.trim(), 10);
    return Number.isFinite(days) && days > 0 ? { min_age_days: days } : {};
  }
  return {};
}

export interface PlaybooksSettingsSectionProps {
  selectedVolume: string;
  volumes: VolumeDriveInfo[];
  onOpenPlanLaunch?: (launch: InspectorPlanLaunchRef) => void;
  onPlaybooksChanged?: (entries: UserPlaybookEntryDto[]) => void;
  onNotice?: (tone: "info" | "danger", message: string) => void;
  onDraftDirtyChange?: (dirty: boolean) => void;
}

export function PlaybooksSettingsSection({
  selectedVolume,
  volumes,
  onOpenPlanLaunch,
  onPlaybooksChanged,
  onNotice,
  onDraftDirtyChange,
}: PlaybooksSettingsSectionProps) {
  const [listData, setListData] = useState<UserPlaybookListDto | null>(null);
  const [loading, setLoading] = useState(false);
  const [busyKey, setBusyKey] = useState<string | null>(null);
  const [notice, setNotice] = useState<{
    tone: "ok" | "warn" | "danger";
    text: string;
  } | null>(null);
  const [copiedId, setCopiedId] = useState<string | null>(null);
  const [confirmDeleteId, setConfirmDeleteId] = useState<string | null>(null);
  const copyTimerRef = useRef<number | null>(null);

  // Editor state
  const [editorMode, setEditorMode] = useState<"closed" | "visual" | "yaml">(
    "closed",
  );
  const [isEditingExisting, setIsEditingExisting] = useState(false);
  const [draftId, setDraftId] = useState("weekly-cleanup");
  const [draftName, setDraftName] = useState("每周空间减负剧本");
  const [draftDesc, setDraftDesc] = useState(
    "组合低风险安全缓存清理与休眠项目构建产物隔离",
  );
  const [draftVolume, setDraftVolume] = useState(selectedVolume || "C:");
  const [draftSteps, setDraftSteps] = useState<DraftStepRow[]>(() => [
    makeDefaultStep(1),
  ]);
  const [draftRawYaml, setDraftRawYaml] = useState("");
  const [draftOverwrite, setDraftOverwrite] = useState(true);

  const isEditorOpen = editorMode !== "closed";
  useEffect(() => {
    onDraftDirtyChange?.(isEditorOpen);
  }, [isEditorOpen, onDraftDirtyChange]);

  useEffect(() => {
    return () => {
      onDraftDirtyChange?.(false);
    };
  }, [onDraftDirtyChange]);

  const loadPlaybooks = useCallback(async () => {
    const bridge = getDesktopBridge();
    if (typeof bridge.listUserPlaybooks !== "function") return;
    setLoading(true);
    try {
      const res = await bridge.listUserPlaybooks();
      setListData(res);
      onPlaybooksChanged?.(res.playbooks);
    } catch (err: unknown) {
      setNotice({
        tone: "danger",
        text: `加载自定义剧本失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setLoading(false);
    }
  }, [onPlaybooksChanged]);

  useEffect(() => {
    void loadPlaybooks();
  }, [loadPlaybooks]);

  useEffect(() => {
    return () => {
      if (copyTimerRef.current !== null) {
        window.clearTimeout(copyTimerRef.current);
      }
    };
  }, []);

  const fixedVolumes = useMemo(() => {
    const fixed = volumes.filter(
      (v) => v.drive_type.toLowerCase() === "fixed",
    );
    return fixed.length > 0 ? fixed : volumes;
  }, [volumes]);

  const openVisualCreate = () => {
    setIsEditingExisting(false);
    setDraftId("weekly-dev-clean");
    setDraftName("每周空间减负剧本");
    setDraftDesc("组合安全缓存清理与休眠项目产物隔离，统一编译为标准 ActionPlan");
    setDraftVolume(selectedVolume || "C:");
    setDraftSteps([makeDefaultStep(1)]);
    setDraftOverwrite(false);
    setNotice(null);
    setEditorMode("visual");
  };

  const openVisualEdit = (entry: UserPlaybookEntryDto) => {
    setIsEditingExisting(true);
    setDraftId(entry.definition.id);
    setDraftName(entry.definition.name);
    setDraftDesc(entry.definition.description ?? "");
    setDraftVolume(entry.definition.target_volume ?? selectedVolume ?? "C:");
    setDraftSteps(entryToDraftSteps(entry.definition));
    setDraftOverwrite(true);
    setNotice(null);
    setEditorMode("visual");
  };

  const openYamlImport = () => {
    setIsEditingExisting(false);
    setDraftRawYaml(
      `schema_version: 1\nid: imported-relief\nname: 导入的治理剧本\ndescription: 仅使用封闭 Recipe 枚举，零任意 Shell\ntarget_volume: ${selectedVolume || "C:"}\nsteps:\n  - step_id: safe-cache\n    recipe_kind: software_safe_cache\n    enabled_by_default: true\n    params:\n      clean_mode: quarantine\n`,
    );
    setDraftOverwrite(true);
    setNotice(null);
    setEditorMode("yaml");
  };

  const idError = useMemo(() => {
    if (editorMode !== "visual") return null;
    const trimmed = draftId.trim();
    if (!trimmed) return "剧本 ID 不能为空";
    if (!PLAYBOOK_ID_REGEX.test(trimmed)) {
      return "ID 仅限字母/数字开头，允许字母、数字、点、短横线与下划线（防路径穿越）";
    }
    return null;
  }, [draftId, editorMode]);

  const nameError =
    editorMode === "visual" && !draftName.trim() ? "剧本名称不能为空" : null;
  const stepsError =
    editorMode === "visual" && draftSteps.length === 0
      ? "剧本至少需要 1 个步骤"
      : draftSteps.some((s) => !s.step_id.trim())
        ? "每个步骤都必须填写唯一的 step_id"
        : null;
  const yamlError =
    editorMode === "yaml" && !draftRawYaml.trim()
      ? "请粘贴有效的 YAML 剧本内容"
      : null;

  const hasValidationError = Boolean(
    idError || nameError || stepsError || yamlError,
  );

  const handleAddStep = () => {
    if (draftSteps.length >= MAX_PLAYBOOK_STEPS) return;
    setDraftSteps((prev) => [...prev, makeDefaultStep(prev.length + 1)]);
  };

  const handleMoveStep = (index: number, delta: -1 | 1) => {
    const nextIdx = index + delta;
    if (nextIdx < 0 || nextIdx >= draftSteps.length) return;
    setDraftSteps((prev) => {
      const next = [...prev];
      const [item] = next.splice(index, 1);
      if (item) {
        next.splice(nextIdx, 0, item);
      }
      return next;
    });
  };

  const handleSavePlaybook = async () => {
    if (hasValidationError) return;
    const bridge = getDesktopBridge();
    if (typeof bridge.saveUserPlaybook !== "function") return;
    setBusyKey("save");
    setNotice(null);
    try {
      const saved =
        editorMode === "yaml"
          ? await bridge.saveUserPlaybook({
              raw_yaml: draftRawYaml,
              overwrite: draftOverwrite,
            })
          : await bridge.saveUserPlaybook({
              definition: {
                schema_version: 1,
                id: draftId.trim(),
                name: draftName.trim(),
                description: draftDesc.trim(),
                target_volume: draftVolume || null,
                steps: draftSteps.map((row) => ({
                  step_id: row.step_id.trim(),
                  recipe_kind: row.recipe_kind,
                  enabled_by_default: row.enabled_by_default,
                  params: buildStepParams(row),
                })),
              },
              overwrite: draftOverwrite,
            });
      setEditorMode("closed");
      await loadPlaybooks();
      setNotice({
        tone: "ok",
        text: `自定义剧本「${saved.name}」（${saved.file_name}，${saved.step_count} 步）已通过封闭 Schema 校验并保存。`,
      });
      onNotice?.("info", `剧本「${saved.name}」已保存`);
    } catch (err: unknown) {
      setNotice({
        tone: "danger",
        text: `保存剧本失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleDeletePlaybook = async (entry: UserPlaybookEntryDto) => {
    const bridge = getDesktopBridge();
    if (typeof bridge.deleteUserPlaybook !== "function") return;
    setBusyKey(`del:${entry.id}`);
    setNotice(null);
    try {
      await bridge.deleteUserPlaybook(entry.id);
      setConfirmDeleteId(null);
      await loadPlaybooks();
      setNotice({
        tone: "ok",
        text: `已删除自定义剧本「${entry.name}」（${entry.file_name}）。`,
      });
    } catch (err: unknown) {
      setNotice({
        tone: "danger",
        text: `删除剧本失败：${normalizeCommandError(err).message}`,
      });
    } finally {
      setBusyKey(null);
    }
  };

  const handleExportYaml = (entry: UserPlaybookEntryDto) => {
    const yaml = entry.redacted_export_yaml || entry.raw_yaml;
    const write = navigator.clipboard?.writeText?.(yaml);
    if (!write) {
      setNotice({
        tone: "warn",
        text: "当前环境不支持自动写入剪贴板，请进入编辑查看内容。",
      });
      return;
    }
    void write
      .then(() => {
        setCopiedId(entry.id);
        onNotice?.("info", `已复制剧本「${entry.name}」的脱敏导出 YAML`);
        if (copyTimerRef.current !== null) {
          window.clearTimeout(copyTimerRef.current);
        }
        copyTimerRef.current = window.setTimeout(() => {
          setCopiedId(null);
        }, 2200);
      })
      .catch(() => {
        setNotice({
          tone: "warn",
          text: "写入剪贴板失败，请检查权限后重试。",
        });
      });
  };

  const handlePreviewPlaybook = (entry: UserPlaybookEntryDto) => {
    if (!onOpenPlanLaunch) return;
    onOpenPlanLaunch({
      recipe_kind: "custom_playbook",
      volume: entry.target_volume || selectedVolume || "C:",
      title: `自定义剧本：${entry.name}`,
      options: { playbook_id: entry.id },
    });
  };

  const playbooks = listData?.playbooks ?? [];
  const parseWarnings = listData?.parse_warnings ?? [];

  return (
    <div className="settings-form-stack" data-testid="playbooks-settings-body">
      <div className="autopilot-toolbar">
        <div className="autopilot-toolbar-left">
          <span className="meta-chip">
            <ShieldCheck size={11} aria-hidden="true" />
            <span>仅允许 8 类封闭 Recipe 枚举 · 零 Shell 执行</span>
          </span>
          {listData?.playbooks_dir && (
            <code
              className="detail-muted mono truncate"
              title={listData.playbooks_dir}
            >
              {listData.playbooks_dir}
            </code>
          )}
        </div>
        <div className="row-actions">
          <button
            type="button"
            className="btn btn-sm"
            onClick={() => void loadPlaybooks()}
            disabled={loading || Boolean(busyKey)}
            data-testid="btn-playbooks-refresh"
          >
            <RefreshCw
              size={12}
              className={loading ? "spin" : undefined}
              aria-hidden="true"
            />
            <span>刷新</span>
          </button>
          <button
            type="button"
            className="btn btn-sm"
            onClick={openYamlImport}
            disabled={Boolean(busyKey)}
            data-testid="btn-playbook-import-yaml"
          >
            <FileInput size={12} aria-hidden="true" />
            <span>导入 YAML</span>
          </button>
          <button
            type="button"
            className="btn btn-sm btn-primary"
            onClick={openVisualCreate}
            disabled={Boolean(busyKey)}
            data-testid="btn-playbook-new-visual"
          >
            <Plus size={12} aria-hidden="true" />
            <span>新建剧本</span>
          </button>
        </div>
      </div>

      {parseWarnings.length > 0 && (
        <div
          className="callout warn callout-compact"
          data-testid="playbooks-parse-warnings"
        >
          <AlertTriangle size={14} aria-hidden="true" />
          <div className="callout-body">
            <strong>
              已安全跳过 {parseWarnings.length} 个格式无效或越权的剧本文件：
            </strong>
            <span>
              {parseWarnings
                .map((w) => `${w.file_name}（${w.reason}）`)
                .join("；")}
            </span>
          </div>
        </div>
      )}

      {/* Visual Step Editor or Raw YAML Importer */}
      {editorMode !== "closed" && (
        <div
          className="autopilot-editor-card"
          data-testid="playbook-editor-card"
        >
          <div className="autopilot-editor-head">
            <div className="row-actions">
              <strong>
                {editorMode === "yaml"
                  ? "导入自定义 YAML 剧本（deny_unknown_fields 严格校验）"
                  : isEditingExisting
                    ? `可视化编辑剧本 (${draftId})`
                    : "可视化新建治理剧本"}
              </strong>
              <div className="seg-ctrl">
                <button
                  type="button"
                  className={`seg-btn ${editorMode === "visual" ? "active" : ""}`}
                  onClick={() => setEditorMode("visual")}
                  data-testid="btn-playbook-editor-mode-visual"
                >
                  <BookOpen size={11} aria-hidden="true" />
                  <span>可视化步骤</span>
                </button>
                <button
                  type="button"
                  className={`seg-btn ${editorMode === "yaml" ? "active" : ""}`}
                  onClick={() => setEditorMode("yaml")}
                  data-testid="btn-playbook-editor-mode-yaml"
                >
                  <Code2 size={11} aria-hidden="true" />
                  <span>YAML 导入</span>
                </button>
              </div>
            </div>
            <button
              type="button"
              className="icon-btn"
              aria-label="关闭剧本编辑器"
              onClick={() => setEditorMode("closed")}
              disabled={busyKey === "save"}
            >
              <X size={13} aria-hidden="true" />
            </button>
          </div>

          {editorMode === "visual" ? (
            <>
              <div className="settings-grid-3">
                <label className="ai-field">
                  <span>剧本 ID（文件名）</span>
                  <input
                    type="text"
                    className={`text-input mono ${idError ? "is-invalid" : ""}`}
                    value={draftId}
                    onChange={(e) => setDraftId(e.target.value)}
                    disabled={isEditingExisting}
                    placeholder="weekly-dev-relief"
                    data-testid="input-playbook-id"
                  />
                  {idError && (
                    <span
                      className="field-error"
                      role="alert"
                      data-testid="error-playbook-id"
                    >
                      {idError}
                    </span>
                  )}
                </label>

                <label className="ai-field">
                  <span>剧本名称</span>
                  <input
                    type="text"
                    className={`text-input ${nameError ? "is-invalid" : ""}`}
                    value={draftName}
                    onChange={(e) => setDraftName(e.target.value)}
                    placeholder="每周开发环境减负剧本"
                    data-testid="input-playbook-name"
                  />
                  {nameError && (
                    <span className="field-error" role="alert">
                      {nameError}
                    </span>
                  )}
                </label>

                <label className="ai-field">
                  <span>默认目标卷</span>
                  <select
                    className="select-input mono"
                    value={draftVolume}
                    onChange={(e) => setDraftVolume(e.target.value)}
                    data-testid="select-playbook-volume"
                  >
                    {fixedVolumes.map((v) => (
                      <option key={v.volume} value={v.volume}>
                        {v.volume} {v.label ? `(${v.label})` : ""}
                      </option>
                    ))}
                  </select>
                </label>
              </div>

              <label className="ai-field">
                <span>剧本说明（可选）</span>
                <input
                  type="text"
                  className="text-input"
                  value={draftDesc}
                  onChange={(e) => setDraftDesc(e.target.value)}
                  placeholder="说明适用场景与预期效果"
                  data-testid="input-playbook-desc"
                />
              </label>

              <div className="playbook-steps-section">
                <div className="playbook-steps-head">
                  <strong>
                    编排步骤（{draftSteps.length} / {MAX_PLAYBOOK_STEPS}）
                  </strong>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={handleAddStep}
                    disabled={draftSteps.length >= MAX_PLAYBOOK_STEPS}
                    data-testid="btn-playbook-add-step"
                  >
                    <Plus size={12} aria-hidden="true" />
                    <span>添加步骤</span>
                  </button>
                </div>

                {stepsError && (
                  <span className="field-error" role="alert">
                    {stepsError}
                  </span>
                )}

                <div className="playbook-step-rows">
                  {draftSteps.map((row, idx) => (
                    <div
                      key={row.uid}
                      className="playbook-step-editor-row"
                      data-testid={`playbook-step-row-${idx}`}
                    >
                      <div className="playbook-step-row-grid">
                        <label className="ai-field">
                          <span>步骤 ID</span>
                          <input
                            type="text"
                            className="text-input mono"
                            value={row.step_id}
                            onChange={(e) =>
                              setDraftSteps((prev) =>
                                prev.map((s) =>
                                  s.uid === row.uid
                                    ? { ...s, step_id: e.target.value }
                                    : s,
                                ),
                              )
                            }
                            data-testid={`input-playbook-step-id-${idx}`}
                          />
                        </label>

                        <label className="ai-field">
                          <span>受控 Recipe 动作（封闭白名单）</span>
                          <select
                            className="select-input"
                            value={row.recipe_kind}
                            onChange={(e) =>
                              setDraftSteps((prev) =>
                                prev.map((s) =>
                                  s.uid === row.uid
                                    ? {
                                        ...s,
                                        recipe_kind: e.target
                                          .value as PlaybookRecipeKind,
                                      }
                                    : s,
                                ),
                              )
                            }
                            data-testid={`select-playbook-step-recipe-${idx}`}
                          >
                            {PLAYBOOK_RECIPE_OPTIONS.map((opt) => (
                              <option key={opt.value} value={opt.value}>
                                {opt.label}
                              </option>
                            ))}
                          </select>
                        </label>

                        <div className="playbook-step-controls">
                          <label className="settings-checkbox-row">
                            <input
                              type="checkbox"
                              checked={row.enabled_by_default}
                              onChange={(e) =>
                                setDraftSteps((prev) =>
                                  prev.map((s) =>
                                    s.uid === row.uid
                                      ? {
                                          ...s,
                                          enabled_by_default: e.target.checked,
                                        }
                                      : s,
                                  ),
                                )
                              }
                            />
                            <span>默认勾选</span>
                          </label>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label="上移步骤"
                            disabled={idx === 0}
                            onClick={() => handleMoveStep(idx, -1)}
                          >
                            <ArrowUp size={12} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label="下移步骤"
                            disabled={idx === draftSteps.length - 1}
                            onClick={() => handleMoveStep(idx, 1)}
                          >
                            <ArrowDown size={12} aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            className="icon-btn"
                            aria-label="移除步骤"
                            disabled={draftSteps.length <= 1}
                            onClick={() =>
                              setDraftSteps((prev) =>
                                prev.filter((s) => s.uid !== row.uid),
                              )
                            }
                          >
                            <Trash2 size={12} aria-hidden="true" />
                          </button>
                        </div>
                      </div>

                      {row.recipe_kind === "software_safe_cache" && (
                        <div className="settings-grid-2">
                          <label className="ai-field">
                            <span>场景域过滤（逗号分隔，如 dev, ai）</span>
                            <input
                              type="text"
                              className="text-input mono"
                              value={row.categories_text}
                              onChange={(e) =>
                                setDraftSteps((prev) =>
                                  prev.map((s) =>
                                    s.uid === row.uid
                                      ? {
                                          ...s,
                                          categories_text: e.target.value,
                                        }
                                      : s,
                                  ),
                                )
                              }
                            />
                          </label>
                          <label className="ai-field">
                            <span>清理模式</span>
                            <select
                              className="select-input"
                              value={row.clean_mode}
                              onChange={(e) =>
                                setDraftSteps((prev) =>
                                  prev.map((s) =>
                                    s.uid === row.uid
                                      ? {
                                          ...s,
                                          clean_mode: e.target.value as
                                            | "quarantine"
                                            | "direct_delete",
                                        }
                                      : s,
                                  ),
                                )
                              }
                            >
                              <option value="quarantine">
                                移入隔离区（推荐可恢复）
                              </option>
                              <option value="direct_delete">
                                直接彻底清理（仅安全缓存）
                              </option>
                            </select>
                          </label>
                        </div>
                      )}

                      {row.recipe_kind === "dormant_project_artifacts" && (
                        <div className="settings-grid-2">
                          <label className="ai-field">
                            <span>生态过滤（如 cargo, node, dotnet）</span>
                            <input
                              type="text"
                              className="text-input mono"
                              value={row.ecosystems_text}
                              onChange={(e) =>
                                setDraftSteps((prev) =>
                                  prev.map((s) =>
                                    s.uid === row.uid
                                      ? {
                                          ...s,
                                          ecosystems_text: e.target.value,
                                        }
                                      : s,
                                  ),
                                )
                              }
                            />
                          </label>
                          <label className="ai-field">
                            <span>休眠天数门槛</span>
                            <input
                              type="number"
                              min={7}
                              max={365}
                              className="text-input mono"
                              value={row.min_dormant_days}
                              onChange={(e) =>
                                setDraftSteps((prev) =>
                                  prev.map((s) =>
                                    s.uid === row.uid
                                      ? {
                                          ...s,
                                          min_dormant_days: e.target.value,
                                        }
                                      : s,
                                  ),
                                )
                              }
                            />
                          </label>
                        </div>
                      )}

                      {(row.recipe_kind === "onedrive_dehydrate" ||
                        row.recipe_kind === "im_cold_media_archive") && (
                        <label className="ai-field">
                          <span>冷文件天数门槛（天）</span>
                          <input
                            type="number"
                            min={1}
                            max={3650}
                            className="text-input mono"
                            value={row.min_age_days}
                            onChange={(e) =>
                              setDraftSteps((prev) =>
                                prev.map((s) =>
                                  s.uid === row.uid
                                    ? { ...s, min_age_days: e.target.value }
                                    : s,
                                ),
                              )
                            }
                          />
                        </label>
                      )}
                    </div>
                  ))}
                </div>
              </div>
            </>
          ) : (
            <label className="ai-field">
              <span>粘贴 YAML 剧本（≤ 256 KiB，≤ 16 步，自动拦截任意 Shell 字段）</span>
              <textarea
                className="text-input mono ai-import-textarea"
                rows={8}
                value={draftRawYaml}
                onChange={(e) => setDraftRawYaml(e.target.value)}
                data-testid="textarea-playbook-raw-yaml"
              />
              {yamlError && (
                <span className="field-error" role="alert">
                  {yamlError}
                </span>
              )}
            </label>
          )}

          <label className="settings-checkbox-row">
            <input
              type="checkbox"
              checked={draftOverwrite}
              onChange={(e) => setDraftOverwrite(e.target.checked)}
              data-testid="checkbox-playbook-overwrite"
            />
            <span>若已存在同名 ID 剧本则覆盖更新</span>
          </label>

          <div className="settings-action-bar">
            <button
              type="button"
              className="btn btn-sm btn-primary"
              onClick={() => void handleSavePlaybook()}
              disabled={busyKey === "save" || hasValidationError}
              data-testid="btn-save-playbook"
            >
              {busyKey === "save" ? (
                <Loader2 size={12} className="spin" aria-hidden="true" />
              ) : (
                <Save size={12} aria-hidden="true" />
              )}
              <span>校验并保存剧本</span>
            </button>
            <button
              type="button"
              className="btn btn-sm"
              onClick={() => setEditorMode("closed")}
              disabled={busyKey === "save"}
            >
              取消
            </button>
          </div>
        </div>
      )}

      {notice && (
        <div
          className={`callout ${notice.tone} callout-compact`}
          role="status"
          data-testid="playbooks-section-notice"
        >
          <span>{notice.text}</span>
        </div>
      )}

      {/* Playbooks List */}
      {playbooks.length === 0 ? (
        <div className="empty-inline" data-testid="playbooks-empty">
          <BookOpen size={14} aria-hidden="true" />
          <span>
            暂无自定义治理剧本；点击「新建剧本」或「导入 YAML」编排可复用的标准 ActionPlan。
          </span>
        </div>
      ) : (
        <div className="autopilot-schedule-list" data-testid="playbooks-list">
          {playbooks.map((pb) => (
            <div
              key={pb.id}
              className="autopilot-schedule-card"
              data-testid={`playbook-card-${pb.id}`}
            >
              <div className="autopilot-schedule-top">
                <div className="autopilot-schedule-title-row">
                  <strong>{pb.name}</strong>
                  <code className="meta-chip mono">{pb.id}.yaml</code>
                  {pb.target_volume && (
                    <span className="meta-chip mono">{pb.target_volume}\</span>
                  )}
                  <span className="meta-chip mono">{pb.step_count} 步</span>
                </div>
                <div className="row-actions">
                  {onOpenPlanLaunch && (
                    <button
                      type="button"
                      className="btn btn-sm btn-primary"
                      disabled={Boolean(busyKey)}
                      onClick={() => handlePreviewPlaybook(pb)}
                      data-testid={`btn-preview-playbook-${pb.id}`}
                    >
                      <Play size={12} aria-hidden="true" />
                      <span>一键预检</span>
                    </button>
                  )}
                  <button
                    type="button"
                    className="btn btn-sm"
                    disabled={Boolean(busyKey)}
                    onClick={() => openVisualEdit(pb)}
                    data-testid={`btn-edit-playbook-${pb.id}`}
                  >
                    <Edit3 size={12} aria-hidden="true" />
                    <span>编辑</span>
                  </button>
                  <button
                    type="button"
                    className="btn btn-sm"
                    onClick={() => handleExportYaml(pb)}
                    title="复制已自动脱敏个人路径前缀的 YAML 以便跨机或团队共享"
                    data-testid={`btn-export-playbook-${pb.id}`}
                  >
                    {copiedId === pb.id ? (
                      <Check size={12} color="var(--green)" aria-hidden="true" />
                    ) : (
                      <ClipboardCopy size={12} aria-hidden="true" />
                    )}
                    <span>
                      {copiedId === pb.id ? "已复制脱敏 YAML" : "导出脱敏 YAML"}
                    </span>
                  </button>
                  {confirmDeleteId === pb.id ? (
                    <>
                      <button
                        type="button"
                        className="btn btn-sm btn-danger"
                        disabled={busyKey === `del:${pb.id}`}
                        onClick={() => void handleDeletePlaybook(pb)}
                        data-testid={`btn-confirm-delete-playbook-${pb.id}`}
                      >
                        确认删除
                      </button>
                      <button
                        type="button"
                        className="btn btn-sm"
                        onClick={() => setConfirmDeleteId(null)}
                      >
                        取消
                      </button>
                    </>
                  ) : (
                    <button
                      type="button"
                      className="btn btn-sm btn-danger"
                      disabled={Boolean(busyKey)}
                      onClick={() => setConfirmDeleteId(pb.id)}
                      data-testid={`btn-delete-playbook-${pb.id}`}
                    >
                      <Trash2 size={12} aria-hidden="true" />
                      <span>删除</span>
                    </button>
                  )}
                </div>
              </div>

              {pb.description && (
                <div className="detail-muted">{pb.description}</div>
              )}

              <div className="playbook-step-chips">
                {pb.definition.steps.map((st) => (
                  <code key={st.step_id} className="meta-chip mono">
                    {st.step_id}: {st.recipe_kind}
                  </code>
                ))}
              </div>
            </div>
          ))}
        </div>
      )}
    </div>
  );
}
