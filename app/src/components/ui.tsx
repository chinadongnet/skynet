import { TriangleAlert, Check, Copy, Inbox, LoaderCircle, Plus, X } from 'lucide-react';
import { useEffect, useId, useRef, useState, type KeyboardEvent, type ReactNode } from 'react';
import { createPortal } from 'react-dom';

import { errorMessage } from '../lib/format';

export function cx(...parts: Array<string | false | null | undefined>): string {
  return parts.filter(Boolean).join(' ');
}

// ---------------------------------------------------------------------------
// 小部件
// ---------------------------------------------------------------------------

export type Tone = 'ok' | 'danger' | 'warn' | 'info' | 'accent' | 'neutral';

export function Badge({ tone = 'neutral', children, title }: { tone?: Tone; children: ReactNode; title?: string }) {
  return (
    <span className={`badge badge-${tone}`} title={title}>
      {children}
    </span>
  );
}

export function Spinner({ size = 16 }: { size?: number }) {
  return <LoaderCircle className="spin" size={size} aria-label="加载中" />;
}

export function EmptyState({ icon, title, children }: { icon?: ReactNode; title: string; children?: ReactNode }) {
  return (
    <div className="state-box">
      <div className="state-icon">{icon ?? <Inbox size={28} />}</div>
      <div className="state-title">{title}</div>
      {children && <div className="state-text">{children}</div>}
    </div>
  );
}

export function ErrorState({ error, onRetry, title = '读取失败' }: { error: unknown; onRetry?: () => void; title?: string }) {
  return (
    <div className="state-box">
      <div className="state-icon state-icon-danger">
        <TriangleAlert size={28} />
      </div>
      <div className="state-title">{title}</div>
      <div className="state-text">{errorMessage(error)}</div>
      {onRetry && (
        <button className="btn" onClick={onRetry}>
          重试
        </button>
      )}
    </div>
  );
}

export function Switch({
  checked,
  onChange,
  disabled,
  label,
}: {
  checked: boolean;
  onChange: (checked: boolean) => void;
  disabled?: boolean;
  label?: string;
}) {
  return (
    <button
      type="button"
      role="switch"
      aria-checked={checked}
      aria-label={label}
      disabled={disabled}
      className={cx('switch', checked && 'switch-on')}
      onClick={() => onChange(!checked)}
    >
      <span className="switch-thumb" />
    </button>
  );
}

export interface SegmentOption<V extends string> {
  value: V;
  label: ReactNode;
  title?: string;
  disabled?: boolean;
}

export function Segmented<V extends string>({
  options,
  value,
  onChange,
  disabled,
  size,
}: {
  options: SegmentOption<V>[];
  value: V | null;
  onChange: (value: V) => void;
  disabled?: boolean;
  size?: 'sm';
}) {
  return (
    <div className={cx('segmented', size === 'sm' && 'segmented-sm')} role="radiogroup">
      {options.map((option) => (
        <button
          key={option.value}
          type="button"
          role="radio"
          aria-checked={option.value === value}
          title={option.title}
          disabled={disabled || option.disabled}
          className={cx('segment', option.value === value && 'segment-on')}
          onClick={() => option.value !== value && onChange(option.value)}
        >
          {option.label}
        </button>
      ))}
    </div>
  );
}

export function Field({
  label,
  hint,
  error,
  children,
  wide,
}: {
  label: ReactNode;
  hint?: ReactNode;
  error?: string | null;
  children: ReactNode;
  wide?: boolean;
}) {
  const labelId = useId();
  return (
    <div className={cx('field', wide && 'field-wide')} role="group" aria-labelledby={labelId}>
      <div className="field-label" id={labelId}>
        {label}
      </div>
      <div className="field-control">{children}</div>
      {error ? <div className="field-error">{error}</div> : hint ? <div className="field-hint">{hint}</div> : null}
    </div>
  );
}

export function CopyButton({ text, label = '复制' }: { text: string; label?: string }) {
  const [copied, setCopied] = useState(false);
  return (
    <button
      type="button"
      className="icon-btn"
      title={label}
      aria-label={label}
      onClick={(event) => {
        event.stopPropagation();
        void navigator.clipboard.writeText(text).then(() => {
          setCopied(true);
          setTimeout(() => setCopied(false), 1200);
        });
      }}
    >
      {copied ? <Check size={14} /> : <Copy size={14} />}
    </button>
  );
}

/** 详情里的“名称：值”一行。 */
export function KV({ label, children, mono }: { label: string; children: ReactNode; mono?: boolean }) {
  return (
    <div className="kv">
      <div className="kv-key">{label}</div>
      <div className={cx('kv-value', mono && 'mono')}>{children}</div>
    </div>
  );
}

/** 字符串列表的编辑器（程序路径、域名、端口）。 */
export function ListEditor({
  items,
  onChange,
  placeholder,
  validate,
  normalize,
  emptyText,
  disabled,
}: {
  items: string[];
  onChange: (items: string[]) => void;
  placeholder?: string;
  /** 返回错误说明，或者 null 表示可以接受。 */
  validate?: (value: string) => string | null;
  normalize?: (value: string) => string;
  emptyText?: string;
  disabled?: boolean;
}) {
  const [draft, setDraft] = useState('');
  const [error, setError] = useState<string | null>(null);

  const add = () => {
    const value = (normalize ? normalize(draft) : draft).trim();
    if (!value) return;
    const problem = validate?.(value) ?? null;
    if (problem) {
      setError(problem);
      return;
    }
    if (items.some((item) => item.toLowerCase() === value.toLowerCase())) {
      setError('已经在列表里了');
      return;
    }
    onChange([...items, value]);
    setDraft('');
    setError(null);
  };

  return (
    <div className="list-editor">
      <div className="list-editor-add">
        <input
          className="input mono"
          value={draft}
          disabled={disabled}
          placeholder={placeholder}
          onChange={(event) => {
            setDraft(event.target.value);
            setError(null);
          }}
          onKeyDown={(event) => {
            if (event.key === 'Enter') {
              event.preventDefault();
              add();
            }
          }}
        />
        <button type="button" className="btn" disabled={disabled || !draft.trim()} onClick={add}>
          <Plus size={14} />
          添加
        </button>
      </div>
      {error && <div className="field-error">{error}</div>}
      {items.length === 0 ? (
        <div className="list-editor-empty">{emptyText ?? '列表为空'}</div>
      ) : (
        <ul className="list-editor-items">
          {items.map((item) => (
            <li key={item}>
              <span className="mono" title={item}>
                {item}
              </span>
              <button
                type="button"
                className="icon-btn"
                title="移除"
                aria-label={`移除 ${item}`}
                disabled={disabled}
                onClick={() => onChange(items.filter((other) => other !== item))}
              >
                <X size={14} />
              </button>
            </li>
          ))}
        </ul>
      )}
    </div>
  );
}

// ---------------------------------------------------------------------------
// 弹层
// ---------------------------------------------------------------------------

const FOCUSABLE = 'button:not([disabled]), [href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])';

/** 把 Tab 焦点留在弹层里。 */
export function trapFocus(event: KeyboardEvent<HTMLElement>): void {
  if (event.key !== 'Tab') return;
  const focusable = [...event.currentTarget.querySelectorAll<HTMLElement>(FOCUSABLE)];
  if (focusable.length === 0) {
    event.preventDefault();
    return;
  }
  const first = focusable[0]!;
  const last = focusable[focusable.length - 1]!;
  const active = document.activeElement;
  if (event.shiftKey && (active === first || active === event.currentTarget)) {
    event.preventDefault();
    last.focus();
  } else if (!event.shiftKey && active === last) {
    event.preventDefault();
    first.focus();
  }
}

export function Modal({
  title,
  onClose,
  children,
  footer,
  width = 560,
  dismissible = true,
}: {
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  footer?: ReactNode;
  width?: number;
  /** 为 false 时不能用 Esc 或点背景关闭（操作进行中）。 */
  dismissible?: boolean;
}) {
  const dialogRef = useRef<HTMLDivElement>(null);
  const titleId = useId();

  useEffect(() => {
    const previous = document.activeElement as HTMLElement | null;
    dialogRef.current?.focus();
    return () => previous?.focus?.();
  }, []);

  return createPortal(
    <div
      className="modal-backdrop"
      onMouseDown={(event) => {
        if (dismissible && event.target === event.currentTarget) onClose();
      }}
    >
      <div
        ref={dialogRef}
        className="modal"
        role="dialog"
        aria-modal="true"
        aria-labelledby={titleId}
        tabIndex={-1}
        style={{ width }}
        onKeyDown={(event) => {
          if (event.key === 'Escape' && dismissible) {
            event.stopPropagation();
            onClose();
          }
          trapFocus(event);
        }}
      >
        <header className="modal-head">
          <h2 id={titleId}>{title}</h2>
          <button className="icon-btn" aria-label="关闭" disabled={!dismissible} onClick={onClose}>
            <X size={16} />
          </button>
        </header>
        <div className="modal-body">{children}</div>
        {footer && <footer className="modal-foot">{footer}</footer>}
      </div>
    </div>,
    document.body,
  );
}

export function ConfirmDialog({
  title,
  children,
  confirmLabel,
  tone = 'primary',
  acknowledge,
  onConfirm,
  onClose,
}: {
  title: string;
  children: ReactNode;
  confirmLabel: string;
  tone?: 'primary' | 'danger';
  /** 给出这段文字时，必须先勾选它才能确认。 */
  acknowledge?: string;
  onConfirm: () => Promise<void> | void;
  onClose: () => void;
}) {
  const [acknowledged, setAcknowledged] = useState(!acknowledge);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const confirm = async () => {
    setBusy(true);
    setError(null);
    try {
      await onConfirm();
      onClose();
    } catch (failure) {
      setError(errorMessage(failure));
      setBusy(false);
    }
  };

  return (
    <Modal
      title={title}
      onClose={onClose}
      dismissible={!busy}
      width={520}
      footer={
        <>
          <button className="btn" disabled={busy} onClick={onClose}>
            取消
          </button>
          <button
            className={cx('btn', tone === 'danger' ? 'btn-danger' : 'btn-primary')}
            disabled={busy || !acknowledged}
            onClick={() => void confirm()}
          >
            {busy && <Spinner size={14} />}
            {confirmLabel}
          </button>
        </>
      }
    >
      <div className="confirm-body">{children}</div>
      {acknowledge && (
        <label className="check confirm-ack">
          <input type="checkbox" checked={acknowledged} onChange={(event) => setAcknowledged(event.target.checked)} />
          <span>{acknowledge}</span>
        </label>
      )}
      {error && <div className="inline-error">{error}</div>}
    </Modal>
  );
}

/** 从右侧滑出的详情面板。不遮挡左边的表格，可以一边看一边点别的行。 */
export function Drawer({
  title,
  onClose,
  children,
  width = 440,
}: {
  title: ReactNode;
  onClose: () => void;
  children: ReactNode;
  width?: number;
}) {
  useEffect(() => {
    const onKey = (event: globalThis.KeyboardEvent) => {
      if (event.key === 'Escape' && !event.defaultPrevented) onClose();
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [onClose]);

  return (
    <aside className="drawer" style={{ width }} aria-label="详情">
      <header className="drawer-head">
        <h2>{title}</h2>
        <button className="icon-btn" aria-label="关闭详情" onClick={onClose}>
          <X size={16} />
        </button>
      </header>
      <div className="drawer-body">{children}</div>
    </aside>
  );
}
