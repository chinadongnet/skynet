import { useMemo, useRef, useState, type MouseEvent } from 'react';

import type { TimeBucket } from '../api/types';
import { formatBytes, formatClock, formatCompact, formatCount, formatDateTime } from '../lib/format';
import { useElementWidth } from '../lib/hooks';

/** 很小的趋势线，用在实时页的速率旁边。 */
export function Sparkline({
  values,
  width = 120,
  height = 28,
  tone,
}: {
  values: readonly number[];
  width?: number;
  height?: number;
  tone: 'in' | 'out';
}) {
  const path = useMemo(() => {
    if (values.length < 2) return null;
    const max = Math.max(1, ...values);
    const step = width / (values.length - 1);
    const points = values.map((value, index) => [index * step, height - 1 - (value / max) * (height - 3)] as const);
    const line = points.map(([x, y], index) => `${index === 0 ? 'M' : 'L'}${x.toFixed(1)},${y.toFixed(1)}`).join(' ');
    return { line, area: `${line} L${width},${height} L0,${height} Z` };
  }, [values, width, height]);

  return (
    <svg className={`sparkline sparkline-${tone}`} width={width} height={height} viewBox={`0 0 ${width} ${height}`} aria-hidden>
      {path && (
        <>
          <path className="sparkline-area" d={path.area} />
          <path className="sparkline-line" d={path.line} />
        </>
      )}
    </svg>
  );
}

const pad = (value: number) => String(value).padStart(2, '0');

function niceMax(value: number, binary: boolean): number {
  if (value <= 0) return binary ? 1024 : 4;
  const base = binary ? 1024 : 10;
  let unit = 1;
  while (value / unit >= base) unit *= base;
  const steps = binary ? [1, 2, 4, 8, 16, 32, 64, 128, 256, 512, 1024] : [1, 2, 4, 5, 8, 10];
  const scaled = value / unit;
  return (steps.find((step) => step >= scaled) ?? base) * unit;
}

export type TimelineMetric = 'bytes' | 'flows';

const MARGIN = { left: 62, right: 12, top: 10, bottom: 22 };

/**
 * 流量随时间变化的柱状图。`buckets` 必须是补齐了空桶的连续序列。
 * 在图上拖动可以选一段时间放大。
 */
export function TimelineChart({
  buckets,
  bucketMs,
  metric,
  height = 190,
  onZoom,
}: {
  buckets: TimeBucket[];
  bucketMs: number;
  metric: TimelineMetric;
  height?: number;
  onZoom?: (from: number, to: number) => void;
}) {
  const [wrapRef, width] = useElementWidth<HTMLDivElement>();
  const [hover, setHover] = useState<number | null>(null);
  const [drag, setDrag] = useState<{ start: number; end: number } | null>(null);
  const dragging = useRef(false);

  const plotWidth = Math.max(10, width - MARGIN.left - MARGIN.right);
  const plotHeight = height - MARGIN.top - MARGIN.bottom;
  const count = buckets.length;
  const barWidth = count > 0 ? plotWidth / count : plotWidth;

  const max = useMemo(() => {
    let peak = 0;
    for (const bucket of buckets) {
      peak = Math.max(peak, metric === 'bytes' ? bucket.bytes_in + bucket.bytes_out : bucket.flows);
    }
    return niceMax(peak, metric === 'bytes');
  }, [buckets, metric]);

  const span = count * bucketMs;
  const tickLabel = (ts: number) => {
    const date = new Date(ts);
    const day = `${pad(date.getMonth() + 1)}-${pad(date.getDate())}`;
    if (bucketMs >= 86_400_000) return day;
    const time = `${pad(date.getHours())}:${pad(date.getMinutes())}`;
    return span > 86_400_000 ? `${day} ${time}` : span <= 600_000 ? formatClock(ts) : time;
  };

  const xTicks = useMemo(() => {
    if (count === 0) return [];
    const wanted = Math.max(2, Math.min(8, Math.floor(plotWidth / 130)));
    const step = Math.max(1, Math.round(count / wanted));
    const ticks: number[] = [];
    for (let index = 0; index < count; index += step) ticks.push(index);
    return ticks;
  }, [count, plotWidth]);

  const indexAt = (event: MouseEvent<SVGSVGElement>): number | null => {
    if (count === 0) return null;
    const bounds = event.currentTarget.getBoundingClientRect();
    const x = event.clientX - bounds.left - MARGIN.left;
    if (x < 0 || x > plotWidth) return null;
    return Math.min(count - 1, Math.floor(x / barWidth));
  };

  const y = (value: number) => MARGIN.top + plotHeight - (value / max) * plotHeight;
  const formatValue = metric === 'bytes' ? formatBytes : formatCompact;
  const hovered = hover !== null ? buckets[hover] : undefined;
  const selection = drag ? { from: Math.min(drag.start, drag.end), to: Math.max(drag.start, drag.end) } : null;
  const gap = barWidth > 3 ? 1 : 0;

  return (
    <div className="chart" ref={wrapRef} style={{ height }}>
      {width > 0 && (
        <svg
          width={width}
          height={height}
          className={onZoom ? 'chart-zoomable' : undefined}
          onMouseMove={(event) => {
            const index = indexAt(event);
            setHover(index);
            if (dragging.current && index !== null) setDrag((current) => (current ? { ...current, end: index } : current));
          }}
          onMouseLeave={() => {
            setHover(null);
            dragging.current = false;
            setDrag(null);
          }}
          onMouseDown={(event) => {
            const index = indexAt(event);
            if (!onZoom || index === null) return;
            dragging.current = true;
            setDrag({ start: index, end: index });
          }}
          onMouseUp={() => {
            if (dragging.current && selection && selection.to > selection.from) {
              const first = buckets[selection.from];
              const last = buckets[selection.to];
              if (first && last) onZoom?.(first.ts, last.ts + bucketMs);
            }
            dragging.current = false;
            setDrag(null);
          }}
        >
          {[0, 0.5, 1].map((fraction) => (
            <g key={fraction}>
              <line className="chart-grid" x1={MARGIN.left} x2={width - MARGIN.right} y1={y(max * fraction)} y2={y(max * fraction)} />
              <text className="chart-label" x={MARGIN.left - 8} y={y(max * fraction) + 4} textAnchor="end">
                {formatValue(max * fraction)}
              </text>
            </g>
          ))}
          {xTicks.map((index) => (
            <text
              key={index}
              className="chart-label"
              x={MARGIN.left + index * barWidth}
              y={height - 6}
              textAnchor={index === 0 ? 'start' : 'middle'}
            >
              {tickLabel(buckets[index]!.ts)}
            </text>
          ))}
          {selection && (
            <rect
              className="chart-selection"
              x={MARGIN.left + selection.from * barWidth}
              y={MARGIN.top}
              width={(selection.to - selection.from + 1) * barWidth}
              height={plotHeight}
            />
          )}
          {hover !== null && !selection && (
            <rect className="chart-hover" x={MARGIN.left + hover * barWidth} y={MARGIN.top} width={barWidth} height={plotHeight} />
          )}
          {buckets.map((bucket, index) => {
            const x = MARGIN.left + index * barWidth + gap / 2;
            const w = Math.max(1, barWidth - gap);
            if (metric === 'flows') {
              if (bucket.flows === 0) return null;
              const top = y(bucket.flows);
              return <rect key={bucket.ts} className="chart-bar-flows" x={x} y={top} width={w} height={MARGIN.top + plotHeight - top} />;
            }
            if (bucket.bytes_in + bucket.bytes_out === 0) return null;
            const inTop = y(bucket.bytes_in);
            const outTop = y(bucket.bytes_in + bucket.bytes_out);
            return (
              <g key={bucket.ts}>
                <rect className="chart-bar-in" x={x} y={inTop} width={w} height={MARGIN.top + plotHeight - inTop} />
                <rect className="chart-bar-out" x={x} y={outTop} width={w} height={inTop - outTop} />
              </g>
            );
          })}
        </svg>
      )}
      {hovered && hover !== null && (
        <div
          className="chart-tip"
          style={
            MARGIN.left + hover * barWidth > width / 2
              ? { right: width - (MARGIN.left + hover * barWidth) + 8 }
              : { left: MARGIN.left + (hover + 1) * barWidth + 8 }
          }
        >
          <div className="chart-tip-time">
            {formatDateTime(hovered.ts)}
            <span className="muted"> 起 {bucketMs >= 3_600_000 ? `${bucketMs / 3_600_000} 小时` : bucketMs >= 60_000 ? `${bucketMs / 60_000} 分钟` : `${bucketMs / 1000} 秒`}</span>
          </div>
          <div className="chart-tip-row">
            <i className="swatch swatch-in" />
            下行 <b>{formatBytes(hovered.bytes_in)}</b>
          </div>
          <div className="chart-tip-row">
            <i className="swatch swatch-out" />
            上行 <b>{formatBytes(hovered.bytes_out)}</b>
          </div>
          <div className="chart-tip-row">
            <i className="swatch swatch-flows" />
            连接 <b>{formatCount(hovered.flows)}</b>
          </div>
        </div>
      )}
    </div>
  );
}
