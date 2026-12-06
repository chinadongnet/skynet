import { useVirtualizer } from '@tanstack/react-virtual';
import { ArrowDown, ArrowUp } from 'lucide-react';
import { memo, useMemo, useRef, type CSSProperties, type KeyboardEvent, type ReactNode } from 'react';

import { cx } from './ui';

export interface Column<T> {
  key: string;
  header: ReactNode;
  /** CSS grid 的列宽，例如 `96px`、`minmax(180px, 2fr)`。 */
  width: string;
  align?: 'left' | 'right' | 'center';
  render: (row: T) => ReactNode;
  /** 给了就可以点表头排序，值会传给 `onSort`。 */
  sortKey?: string;
  headerTitle?: string;
}

export interface SortState {
  key: string;
  dir: 'asc' | 'desc';
}

interface Props<T> {
  rows: readonly T[];
  columns: Column<T>[];
  rowKey: (row: T) => number | string;
  rowHeight?: number;
  selectedKey?: number | string | null;
  onRowClick?: (row: T) => void;
  rowClass?: (row: T) => string | undefined;
  sort?: SortState | null;
  onSort?: (key: string) => void;
  /** 表格内容的最小宽度，窗口更窄时横向滚动。 */
  minWidth?: number;
  /** 没有行的时候显示什么。 */
  empty?: ReactNode;
}

interface RowProps<T> {
  row: T;
  columns: Column<T>[];
  top: number;
  height: number;
  selected: boolean;
  className: string | undefined;
  onClick: ((row: T) => void) | undefined;
}

function CellsInner<T>({ row, columns }: { row: T; columns: Column<T>[] }) {
  return (
    <>
      {columns.map((column) => (
        <div key={column.key} className={cx('vt-cell', column.align && `vt-${column.align}`)} role="cell">
          {column.render(row)}
        </div>
      ))}
    </>
  );
}

// 单元格只跟行对象有关。实时表每次刷新只有被更新的那些流是新对象，其余行的单元格不重渲染；
// 上面来了新行、整表往下挪的时候，变的只是外层的位置。
const Cells = memo(CellsInner) as typeof CellsInner;

function RowInner<T>({ row, columns, top, height, selected, className, onClick }: RowProps<T>) {
  return (
    <div
      className={cx('vt-row', selected && 'vt-row-selected', onClick && 'vt-row-clickable', className)}
      style={{ transform: `translateY(${top}px)`, height }}
      role="row"
      aria-selected={selected}
      onClick={onClick ? () => onClick(row) : undefined}
    >
      <Cells row={row} columns={columns} />
    </div>
  );
}

const Row = memo(RowInner) as typeof RowInner;

/**
 * 虚拟滚动的表格：只渲染看得见的行，几千上万行也不卡。
 * 行高固定，列宽由 CSS grid 决定，表头和行共用同一份列定义。
 */
export function VirtualTable<T>({
  rows,
  columns,
  rowKey,
  rowHeight = 30,
  selectedKey,
  onRowClick,
  rowClass,
  sort,
  onSort,
  minWidth,
  empty,
}: Props<T>) {
  const scrollRef = useRef<HTMLDivElement>(null);
  const virtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollRef.current,
    estimateSize: () => rowHeight,
    overscan: 12,
  });

  // 没有行的时候不撑开最小宽度：空状态的说明要完整地落在看得见的范围里。
  const noRows = rows.length === 0;
  const gridStyle = useMemo(
    () => ({ '--vt-cols': columns.map((column) => column.width).join(' '), minWidth: noRows ? undefined : minWidth }) as CSSProperties,
    [columns, minWidth, noRows],
  );

  const onKeyDown = (event: KeyboardEvent<HTMLDivElement>) => {
    if (!onRowClick || (event.key !== 'ArrowDown' && event.key !== 'ArrowUp')) return;
    if (rows.length === 0) return;
    event.preventDefault();
    const current = selectedKey == null ? -1 : rows.findIndex((row) => rowKey(row) === selectedKey);
    const next = Math.min(rows.length - 1, Math.max(0, current + (event.key === 'ArrowDown' ? 1 : -1)));
    const row = rows[next];
    if (row !== undefined && next !== current) {
      onRowClick(row);
      virtualizer.scrollToIndex(next);
    }
  };

  return (
    <div className="vt" ref={scrollRef} tabIndex={0} onKeyDown={onKeyDown} role="table" aria-rowcount={rows.length}>
      <div className="vt-inner" style={gridStyle}>
        <div className="vt-head" role="row">
          {columns.map((column) => {
            const sorted = sort && column.sortKey === sort.key ? sort.dir : null;
            return (
              <div
                key={column.key}
                className={cx('vt-cell', 'vt-th', column.align && `vt-${column.align}`, column.sortKey && 'vt-sortable')}
                role="columnheader"
                title={column.headerTitle}
                aria-sort={sorted === 'asc' ? 'ascending' : sorted === 'desc' ? 'descending' : undefined}
                onClick={column.sortKey && onSort ? () => onSort(column.sortKey!) : undefined}
              >
                <span>{column.header}</span>
                {sorted === 'asc' && <ArrowUp size={12} />}
                {sorted === 'desc' && <ArrowDown size={12} />}
              </div>
            );
          })}
        </div>
        {rows.length === 0 ? (
          <div className="vt-empty">{empty}</div>
        ) : (
          <div className="vt-body" style={{ height: virtualizer.getTotalSize() }}>
            {virtualizer.getVirtualItems().map((item) => {
              const row = rows[item.index];
              if (row === undefined) return null;
              const key = rowKey(row);
              return (
                <Row
                  key={key}
                  row={row}
                  columns={columns}
                  top={item.start}
                  height={rowHeight}
                  selected={selectedKey != null && key === selectedKey}
                  className={rowClass?.(row)}
                  onClick={onRowClick}
                />
              );
            })}
          </div>
        )}
      </div>
    </div>
  );
}
