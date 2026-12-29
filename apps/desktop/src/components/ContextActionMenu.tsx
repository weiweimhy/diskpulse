import {
  Copy,
  Eye,
  EyeOff,
  FolderOpen,
  SlidersHorizontal,
} from "lucide-react";
import {
  useEffect,
  useLayoutEffect,
  useMemo,
  useRef,
  useState,
  type KeyboardEvent as ReactKeyboardEvent,
} from "react";
import { createPortal } from "react-dom";
import { isPureDriveRoot } from "../services/rowActions";

export interface ContextMenuTarget {
  x: number;
  y: number;
  fullPath: string;
  displayName: string;
  isIgnored: boolean;
  canInspect?: boolean;
  onInspect?: () => void;
}

export interface ContextActionMenuProps {
  target: ContextMenuTarget | null;
  onClose: () => void;
  onOpenInExplorer: (fullPath: string) => void;
  onCopyPath: (fullPath: string) => void;
  onToggleIgnore?: (fullPath: string, nextIgnored: boolean) => void;
}

interface MenuItemSpec {
  id:
    | "inspect"
    | "open_explorer"
    | "copy_path"
    | "toggle_ignore";
  label: string;
  hint?: string;
  icon: React.ReactNode;
  action: () => void;
  testId: string;
}

const VIEWPORT_MARGIN = 8;
const FALLBACK_MENU_WIDTH = 224;
const FALLBACK_MENU_HEIGHT = 168;

export function ContextActionMenu({
  target,
  onClose,
  onOpenInExplorer,
  onCopyPath,
  onToggleIgnore,
}: ContextActionMenuProps) {
  const menuRef = useRef<HTMLDivElement | null>(null);
  const itemRefs = useRef<Array<HTMLButtonElement | null>>([]);
  const [coords, setCoords] = useState<{ left: number; top: number }>({
    left: 0,
    top: 0,
  });
  const [activeIndex, setActiveIndex] = useState(0);

  const items = useMemo<MenuItemSpec[]>(() => {
    if (!target) return [];
    const list: MenuItemSpec[] = [];
    if (target.onInspect && target.canInspect !== false) {
      const inspectFn = target.onInspect;
      list.push({
        id: "inspect",
        label: "查看详情与处置",
        icon: <SlidersHorizontal size={13} aria-hidden="true" />,
        action: inspectFn,
        testId: "ctx-menu-inspect",
      });
    }
    list.push({
      id: "open_explorer",
      label: "在资源管理器中打开",
      icon: <FolderOpen size={13} aria-hidden="true" />,
      action: () => onOpenInExplorer(target.fullPath),
      testId: "ctx-menu-open-explorer",
    });
    list.push({
      id: "copy_path",
      label: "复制完整路径",
      icon: <Copy size={13} aria-hidden="true" />,
      action: () => onCopyPath(target.fullPath),
      testId: "ctx-menu-copy-path",
    });
    if (onToggleIgnore && !isPureDriveRoot(target.fullPath)) {
      const nextIgnored = !target.isIgnored;
      list.push({
        id: "toggle_ignore",
        label: target.isIgnored ? "取消忽略" : "忽略此路径",
        icon: target.isIgnored ? (
          <Eye size={13} aria-hidden="true" />
        ) : (
          <EyeOff size={13} aria-hidden="true" />
        ),
        action: () => onToggleIgnore(target.fullPath, nextIgnored),
        testId: target.isIgnored
          ? "ctx-menu-unignore-path"
          : "ctx-menu-ignore-path",
      });
    }
    return list;
  }, [onCopyPath, onOpenInExplorer, onToggleIgnore, target]);

  // Compute four-edge viewport-clamped / flipped coordinates on open.
  useLayoutEffect(() => {
    if (!target) return;
    const rect = menuRef.current?.getBoundingClientRect();
    const menuW = rect && rect.width > 0 ? rect.width : FALLBACK_MENU_WIDTH;
    const menuH = rect && rect.height > 0 ? rect.height : FALLBACK_MENU_HEIGHT;
    const vw = typeof window !== "undefined" ? window.innerWidth : 1280;
    const vh = typeof window !== "undefined" ? window.innerHeight : 800;

    let left = target.x;
    if (left + menuW + VIEWPORT_MARGIN > vw) {
      left = target.x - menuW;
    }
    left = Math.max(
      VIEWPORT_MARGIN,
      Math.min(left, Math.max(VIEWPORT_MARGIN, vw - menuW - VIEWPORT_MARGIN)),
    );

    let top = target.y;
    if (top + menuH + VIEWPORT_MARGIN > vh) {
      top = target.y - menuH;
    }
    top = Math.max(
      VIEWPORT_MARGIN,
      Math.min(top, Math.max(VIEWPORT_MARGIN, vh - menuH - VIEWPORT_MARGIN)),
    );

    setCoords({ left, top });
    setActiveIndex(0);
  }, [target, items.length]);

  // Focus first item when menu opens so ArrowUp/ArrowDown/Enter work immediately.
  useEffect(() => {
    if (!target || items.length === 0) return;
    itemRefs.current[0]?.focus({ preventScroll: true });
  }, [target, items.length]);

  // Dismiss on outside pointerdown, Escape, blur, resize, or scroll.
  useEffect(() => {
    if (!target) return;
    const onPointerDown = (e: MouseEvent) => {
      if (menuRef.current && !menuRef.current.contains(e.target as Node)) {
        onClose();
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === "Escape") {
        e.preventDefault();
        e.stopPropagation();
        onClose();
      }
    };
    const onDismiss = () => onClose();

    window.addEventListener("mousedown", onPointerDown, true);
    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("resize", onDismiss);
    window.addEventListener("blur", onDismiss);
    window.addEventListener("scroll", onDismiss, true);
    return () => {
      window.removeEventListener("mousedown", onPointerDown, true);
      window.removeEventListener("keydown", onKeyDown, true);
      window.removeEventListener("resize", onDismiss);
      window.removeEventListener("blur", onDismiss);
      window.removeEventListener("scroll", onDismiss, true);
    };
  }, [onClose, target]);

  if (!target || items.length === 0) {
    return null;
  }

  const moveFocus = (nextIdx: number) => {
    const count = items.length;
    if (count === 0) return;
    const wrapped = ((nextIdx % count) + count) % count;
    setActiveIndex(wrapped);
    itemRefs.current[wrapped]?.focus({ preventScroll: true });
  };

  const handleMenuKeyDown = (e: ReactKeyboardEvent<HTMLDivElement>) => {
    if (e.key === "ArrowDown") {
      e.preventDefault();
      moveFocus(activeIndex + 1);
    } else if (e.key === "ArrowUp") {
      e.preventDefault();
      moveFocus(activeIndex - 1);
    } else if (e.key === "Home") {
      e.preventDefault();
      moveFocus(0);
    } else if (e.key === "End") {
      e.preventDefault();
      moveFocus(items.length - 1);
    } else if (e.key === "Escape") {
      e.preventDefault();
      e.stopPropagation();
      onClose();
    }
  };

  const content = (
    <div
      ref={menuRef}
      role="menu"
      aria-label={`${target.displayName} 快捷操作菜单`}
      className="context-action-menu"
      style={{ left: `${coords.left}px`, top: `${coords.top}px` }}
      onKeyDown={handleMenuKeyDown}
      onContextMenu={(e) => e.preventDefault()}
      data-testid="context-action-menu"
    >
      <div className="context-menu-header" title={target.fullPath}>
        <span className="context-menu-title truncate">{target.displayName}</span>
        <span className="context-menu-path mono truncate">{target.fullPath}</span>
      </div>
      <div className="context-menu-sep" role="separator" />
      {items.map((item, idx) => (
        <button
          key={item.id}
          ref={(el) => {
            itemRefs.current[idx] = el;
          }}
          type="button"
          role="menuitem"
          tabIndex={activeIndex === idx ? 0 : -1}
          className="context-menu-item"
          data-testid={item.testId}
          onMouseEnter={() => setActiveIndex(idx)}
          onClick={(e) => {
            e.stopPropagation();
            onClose();
            item.action();
          }}
        >
          <span className="context-menu-item-icon">{item.icon}</span>
          <span className="context-menu-item-label">{item.label}</span>
        </button>
      ))}
    </div>
  );

  if (typeof document === "undefined") {
    return content;
  }
  return createPortal(content, document.body);
}
