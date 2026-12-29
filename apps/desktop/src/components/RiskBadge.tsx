import {
  CheckCircle2,
  FolderOpen,
  FolderOutput,
  HelpCircle,
  ShieldAlert,
  Wrench,
} from "lucide-react";
import type { RiskState } from "../types/ipc";

interface RiskMeta {
  label: string;
  description: string;
}

const RISK_META: Record<RiskState, RiskMeta> = {
  safe: {
    label: "可直清",
    description: "缓存、临时文件、旧日志或孤儿残留，支持批量隔离清理",
  },
  command: {
    label: "专用瘦身",
    description: "需通过官方 API 或受控命令释放（如 virtdisk.dll / DISM / VSS）",
  },
  migrate: {
    label: "建议搬家",
    description: "大模型权重或核心数据，推荐原生迁移、环境变量引流或事务性 Junction",
  },
  forbidden: {
    label: "核心禁删",
    description: "系统受保护黑名单路径，引擎层禁止删除或创建 Junction",
  },
  unknown: {
    label: "未识别",
    description: "尚未命中离线规则，可查看本地结构画像或通过 diskpulse-cli 交由外部 AI Agent 分析",
  },
};

export interface RiskBadgeProps {
  state: RiskState;
  isContainer?: boolean;
  showTitle?: boolean;
}

function renderIcon(state: RiskState) {
  const size = 12;
  switch (state) {
    case "safe":
      return <CheckCircle2 size={size} aria-hidden="true" />;
    case "command":
      return <Wrench size={size} aria-hidden="true" />;
    case "migrate":
      return <FolderOutput size={size} aria-hidden="true" />;
    case "forbidden":
      return <ShieldAlert size={size} aria-hidden="true" />;
    case "unknown":
      return <HelpCircle size={size} aria-hidden="true" />;
  }
}

export function RiskBadge({
  state,
  isContainer = false,
  showTitle = true,
}: RiskBadgeProps) {
  if (isContainer) {
    return (
      <span
        className="risk-badge container"
        title={
          showTitle
            ? "目录外壳受保护以防整目录误删，请展开查看内部可清理或可搬家的子目录"
            : undefined
        }
        data-risk-state="container"
      >
        <FolderOpen size={12} aria-hidden="true" />
        <span>目录容器</span>
      </span>
    );
  }
  const meta = RISK_META[state];
  return (
    <span
      className={`risk-badge ${state}`}
      title={showTitle ? meta.description : undefined}
      data-risk-state={state}
    >
      {renderIcon(state)}
      <span>{meta.label}</span>
    </span>
  );
}
