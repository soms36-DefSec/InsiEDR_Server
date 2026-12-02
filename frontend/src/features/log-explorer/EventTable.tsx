import React, { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  flexRender,
  type ColumnOrderState,
  type ColumnPinningState,
  type ColumnSizingState,
  type ColumnVisibilityState,
} from '@tanstack/react-table';
import {
  getCoreRowModel,
  useLegacyTable,
  type LegacyColumnDef,
} from '@tanstack/react-table/legacy';
import { useVirtualizer } from '@tanstack/react-virtual';
import {
  AlertTriangle,
  ArrowLeft,
  ArrowRight,
  Check,
  Columns3,
  Copy,
  Pin,
  RotateCcw,
  X,
} from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { useWorkspaceStore } from '../../stores/workspace.store';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { SOC_TABLE_COLUMNS, type SecurityEvent } from './event.types';
import { extractParameterBreakdown } from './eventFeatures';
import { formatDateTime } from '../../utils/formatters';

export interface EventTableProps {
  events: SecurityEvent[];
  selectedEventId: string | null;
  isLoading: boolean;
  searchFailed?: boolean;
  onSelectEvent: (event: SecurityEvent) => void;
  onScrollPositionChange: (isAtTop: boolean) => void;
  onNearBottom?: () => void;
  onViewportReady?: (el: HTMLDivElement | null) => void;
}

interface InspectedCellValue {
  label: string;
  value: string;
  eventId: string;
  userName: string;
}

const ROW_HEIGHT = 42;
const RIGHT_ALIGNED_COLS = new Set<string>(['severity', 'ingest_time']);

export const EventTable: React.FC<EventTableProps> = ({
  events,
  selectedEventId,
  isLoading,
  searchFailed,
  onSelectEvent,
  onScrollPositionChange,
  onNearBottom,
  onViewportReady,
}) => {
  const [scrollEl, setScrollEl] = useState<HTMLDivElement | null>(null);
  const attachScrollViewport = useCallback(
    (node: HTMLDivElement | null) => {
      setScrollEl((prev) => (prev === node ? prev : node));
      onViewportReady?.(node);
    },
    [onViewportReady],
  );
  const wasAtTopRef = useRef(true);
  const [columnsMenuOpen, setColumnsMenuOpen] = useState(false);
  const [inspectedCell, setInspectedCell] = useState<InspectedCellValue | null>(null);
  const [copiedInspected, setCopiedInspected] = useState(false);

  useEffect(() => {
    if (!inspectedCell) return;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') {
        setInspectedCell(null);
      }
    };
    window.addEventListener('keydown', onKey);
    return () => window.removeEventListener('keydown', onKey);
  }, [inspectedCell]);

  const columnVisibility = useWorkspaceStore((s) => s.columnVisibility) as ColumnVisibilityState;
  const columnOrder = useWorkspaceStore((s) => s.columnOrder) as ColumnOrderState;
  const columnPinning = useWorkspaceStore((s) => s.columnPinning) as ColumnPinningState;
  const columnSizing = useWorkspaceStore((s) => s.columnSizing) as ColumnSizingState;

  const setColumnVisibility = useWorkspaceStore((s) => s.setColumnVisibility);
  const setColumnOrder = useWorkspaceStore((s) => s.setColumnOrder);
  const setColumnPinning = useWorkspaceStore((s) => s.setColumnPinning);
  const setColumnSizing = useWorkspaceStore((s) => s.setColumnSizing);
  const toggleColumnVisibility = useWorkspaceStore((s) => s.toggleColumnVisibility);
  const togglePinColumn = useWorkspaceStore((s) => s.togglePinColumn);
  const resetColumns = useWorkspaceStore((s) => s.resetColumns);

  const openFullValueModal = useCallback((label: string, value: string, ev: SecurityEvent) => {
    setCopiedInspected(false);
    setInspectedCell({
      label,
      value,
      eventId: ev.event_id,
      userName: ev.user_name || 'system',
    });
  }, []);

  const columns = useMemo<Array<LegacyColumnDef<SecurityEvent>>>(
    () => [
      {
        id: 'event_time',
        accessorKey: 'event_time',
        header: 'Event Timestamp',
        size: 180,
        minSize: 160,
        cell: ({ row }) => (
          <span
            className="block truncate font-mono text-xs text-slate-900 tabular-nums whitespace-nowrap"
            title={row.original.event_time}
          >
            {formatDateTime(row.original.event_time)}
          </span>
        ),
      },
      {
        id: 'user_name',
        accessorKey: 'user_name',
        header: 'Username',
        size: 145,
        minSize: 110,
        cell: ({ row }) => (
          <span
            className="block truncate font-medium text-xs text-slate-900"
            title={row.original.user_name || 'system'}
          >
            {row.original.user_name || 'system'}
          </span>
        ),
      },
      {
        id: 'event_type',
        accessorKey: 'event_type',
        header: 'Category',
        size: 125,
        minSize: 95,
        cell: ({ row }) => (
          <span className="inline-flex max-w-full truncate rounded border border-violet-200 bg-violet-50 px-1.5 py-0.5 font-mono text-[11px] font-medium text-violet-900">
            {row.original.event_type || 'telemetry'}
          </span>
        ),
      },
      {
        id: 'event_action',
        accessorKey: 'event_action',
        header: 'Action',
        size: 150,
        minSize: 110,
        cell: ({ row }) => (
          <span className="block truncate text-xs text-slate-800" title={row.original.event_action || ''}>
            {row.original.event_action || '—'}
          </span>
        ),
      },
      {
        id: 'parameters',
        accessorFn: (row) => extractParameterBreakdown(row).summaryText,
        header: 'Parameter Breakdown',
        size: 380,
        minSize: 240,
        cell: ({ row }) => {
          const breakdown = extractParameterBreakdown(row.original);
          return (
            <div className="flex min-w-0 items-center justify-between gap-1.5">
              <div
                className="flex min-w-0 flex-1 items-center gap-1.5 overflow-hidden"
                title={breakdown.summaryText}
              >
                <span className="shrink-0 rounded bg-violet-950 px-1.5 py-0.5 font-mono text-[10px] font-semibold text-white">
                  {breakdown.domain}
                </span>
                <span className="min-w-0 truncate font-mono text-[11px] text-slate-700">
                  [{breakdown.items.map((it) => `${it.key}=${it.value}`).join(', ')}]
                </span>
              </div>
              {breakdown.summaryText.length > 48 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    openFullValueModal('Parameter Breakdown', breakdown.summaryText, row.original);
                  }}
                  aria-label={`View full parameters for ${row.original.event_id}`}
                  title="View full parameter breakdown"
                  className={`shrink-0 rounded border border-slate-300 bg-white px-1.5 py-0.5 text-[10px] font-medium text-slate-700 hover:border-violet-500 hover:bg-violet-50 hover:text-violet-900 cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  Full
                </button>
              )}
            </div>
          );
        },
      },
      {
        id: 'severity',
        accessorKey: 'severity',
        header: 'Severity',
        size: 135,
        minSize: 115,
        cell: ({ row }) => {
          const sev = row.original.severity ?? 10;
          return (
            <div className="flex items-center justify-end gap-1.5">
              <Badge variant="risk" level={sev} size="sm" />
              <span className="w-6 text-right font-mono text-[11px] text-slate-500 tabular-nums">
                {sev}
              </span>
            </div>
          );
        },
      },
      {
        id: 'dest_ip',
        accessorKey: 'dest_ip',
        header: 'Destination IP',
        size: 140,
        minSize: 100,
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs text-slate-700 tabular-nums">
            {row.original.dest_ip || '—'}
          </span>
        ),
      },
      {
        id: 'file_hash',
        accessorKey: 'file_hash',
        header: 'File Hash',
        size: 190,
        minSize: 120,
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs text-slate-600" title={row.original.file_hash || ''}>
            {row.original.file_hash || '—'}
          </span>
        ),
      },
      {
        id: 'process_guid',
        accessorKey: 'process_guid',
        header: 'Process GUID',
        size: 180,
        minSize: 120,
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs text-slate-600" title={row.original.process_guid || ''}>
            {row.original.process_guid || '—'}
          </span>
        ),
      },
      {
        id: 'usb_device_id',
        accessorKey: 'usb_device_id',
        header: 'USB Device ID',
        size: 150,
        minSize: 100,
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs text-slate-600" title={row.original.usb_device_id || ''}>
            {row.original.usb_device_id || '—'}
          </span>
        ),
      },
      {
        id: 'ingest_time',
        accessorKey: 'ingest_time',
        header: 'Ingestion Timestamp',
        size: 180,
        minSize: 145,
        cell: ({ row }) => (
          <span className="block truncate text-right font-mono text-xs text-slate-600 tabular-nums whitespace-nowrap">
            {formatDateTime(row.original.ingest_time)}
          </span>
        ),
      },
      {
        id: 'event_id',
        accessorKey: 'event_id',
        header: 'Event ID',
        size: 170,
        minSize: 110,
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs text-slate-600" title={row.original.event_id}>
            {row.original.event_id}
          </span>
        ),
      },
      {
        id: 'correlation_id',
        accessorKey: 'correlation_id',
        header: 'Correlation ID',
        size: 170,
        minSize: 110,
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs text-slate-600" title={row.original.correlation_id || ''}>
            {row.original.correlation_id || '—'}
          </span>
        ),
      },
    ],
    [openFullValueModal],
  );

  const table = useLegacyTable({
    data: events,
    columns,
    getRowId: (row) => row.event_id,
    getCoreRowModel: getCoreRowModel(),
    enableColumnResizing: true,
    columnResizeMode: 'onChange',
    state: {
      columnVisibility,
      columnOrder,
      columnPinning,
      columnSizing,
    },
    onColumnVisibilityChange: (updater) => {
      const next = typeof updater === 'function' ? updater(columnVisibility) : updater;
      setColumnVisibility(next);
    },
    onColumnOrderChange: (updater) => {
      const next = typeof updater === 'function' ? updater(columnOrder) : updater;
      setColumnOrder(next);
    },
    onColumnPinningChange: (updater) => {
      const next = typeof updater === 'function' ? updater(columnPinning) : updater;
      setColumnPinning(next);
    },
    onColumnSizingChange: (updater) => {
      const next = typeof updater === 'function' ? updater(columnSizing) : updater;
      setColumnSizing(next);
    },
  });

  const rows = table.getRowModel().rows;

  // eslint-disable-next-line react-hooks/incompatible-library
  const rowVirtualizer = useVirtualizer({
    count: rows.length,
    getScrollElement: () => scrollEl,
    estimateSize: () => ROW_HEIGHT,
    overscan: 10,
  });

  const visibleColumns = table.getVisibleLeafColumns();
  const totalWidth = visibleColumns.reduce((acc, col) => acc + col.getSize(), 0);

  const pinnedLeftOffsets = useMemo(() => {
    const offsets: Record<string, number> = {};
    let leftCursor = 0;
    for (const col of visibleColumns) {
      if (col.getIsPinned() === 'start') {
        offsets[col.id] = leftCursor;
        leftCursor += col.getSize();
      }
    }
    return offsets;
  }, [visibleColumns]);

  const moveColumn = (colId: string, direction: -1 | 1) => {
    const current = [...columnOrder];
    const idx = current.indexOf(colId);
    if (idx === -1) return;
    const target = idx + direction;
    if (target < 0 || target >= current.length) return;
    [current[idx], current[target]] = [current[target], current[idx]];
    setColumnOrder(current);
  };

  const handleScroll = (e: React.UIEvent<HTMLDivElement>) => {
    const el = e.currentTarget;
    const atTop = el.scrollTop <= 16;
    if (atTop !== wasAtTopRef.current) {
      wasAtTopRef.current = atTop;
      onScrollPositionChange(atTop);
    }
    if (onNearBottom && el.scrollHeight - el.scrollTop - el.clientHeight < 200) {
      onNearBottom();
    }
  };

  const handleRowKeyDown = (e: React.KeyboardEvent<HTMLDivElement>, idx: number, ev: SecurityEvent) => {
    if (e.key === 'Enter' || e.key === ' ') {
      e.preventDefault();
      onSelectEvent(ev);
    } else if (e.key === 'ArrowDown' && idx + 1 < rows.length) {
      e.preventDefault();
      rowVirtualizer.scrollToIndex(idx + 1, { align: 'auto' });
      onSelectEvent(rows[idx + 1].original);
    } else if (e.key === 'ArrowUp' && idx > 0) {
      e.preventDefault();
      rowVirtualizer.scrollToIndex(idx - 1, { align: 'auto' });
      onSelectEvent(rows[idx - 1].original);
    }
  };

  return (
    <>
      <div className="flex flex-col overflow-hidden rounded-md border border-slate-200 bg-white shadow-xs">
        {/* Column Configuration Header Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-slate-200 bg-slate-50 px-4 py-2 text-xs">
          <div className="flex items-center gap-3">
            <span className="font-semibold text-slate-900">
              Security Events ({visibleColumns.length} / {SOC_TABLE_COLUMNS.length} columns visible)
            </span>
            <span className="hidden text-[11px] text-slate-500 md:inline">
              Select row or press Enter to inspect structured parameters
            </span>
          </div>
          <div className="relative">
            <button
              type="button"
              onClick={() => setColumnsMenuOpen((o) => !o)}
              aria-expanded={columnsMenuOpen}
              className={`inline-flex h-7 items-center gap-1.5 rounded border border-slate-300 bg-white px-2.5 text-xs font-medium text-slate-800 hover:border-violet-400 hover:bg-violet-50 hover:text-violet-950 cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              <Columns3 className="h-3.5 w-3.5 text-violet-700" aria-hidden="true" />
              <span>Customize columns</span>
            </button>

            {columnsMenuOpen && (
              <div className="absolute right-0 z-30 mt-2 w-80 max-w-[calc(100vw-2rem)] rounded-md border border-slate-300 bg-white p-3 shadow-lg">
                <div className="mb-2 flex items-center justify-between border-b border-slate-200 pb-2">
                  <span className="font-semibold text-slate-900">Columns · Show / Pin / Order</span>
                  <button
                    type="button"
                    onClick={resetColumns}
                    className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-violet-800 hover:underline cursor-pointer ${FOCUS_RING_CLASS}`}
                  >
                    <RotateCcw className="h-3 w-3" aria-hidden="true" />
                    Reset
                  </button>
                </div>
                <div className="max-h-72 space-y-1 overflow-y-auto pr-1">
                  {columnOrder.map((colId, idx) => {
                    const meta = SOC_TABLE_COLUMNS.find((c) => String(c.id) === colId);
                    if (!meta) return null;
                    const visible = columnVisibility[colId] ?? meta.defaultVisible;
                    const pinned = (columnPinning.start || []).includes(colId);
                    return (
                      <div
                        key={colId}
                        className="flex items-center justify-between rounded px-2 py-1 hover:bg-violet-50/70"
                      >
                        <label className="flex flex-1 items-center gap-2 text-xs text-slate-800 cursor-pointer">
                          <input
                            type="checkbox"
                            checked={visible}
                            onChange={() => toggleColumnVisibility(colId)}
                            className="accent-violet-700"
                          />
                          <span className="truncate">{meta.label}</span>
                        </label>
                        <div className="flex items-center gap-1">
                          <button
                            type="button"
                            onClick={() => togglePinColumn(colId)}
                            title={pinned ? 'Unpin column' : 'Pin column left'}
                            aria-label={pinned ? `Unpin ${meta.label}` : `Pin ${meta.label} left`}
                            className={`rounded p-1 cursor-pointer ${FOCUS_RING_CLASS} ${
                              pinned
                                ? 'bg-violet-800 text-white'
                                : 'text-slate-500 hover:bg-violet-100 hover:text-violet-900'
                            }`}
                          >
                            <Pin className="h-3 w-3" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => moveColumn(colId, -1)}
                            disabled={idx === 0}
                            title="Move left"
                            aria-label={`Move ${meta.label} left`}
                            className={`rounded p-1 text-slate-500 hover:bg-violet-100 hover:text-violet-900 disabled:opacity-30 cursor-pointer ${FOCUS_RING_CLASS}`}
                          >
                            <ArrowLeft className="h-3 w-3" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => moveColumn(colId, 1)}
                            disabled={idx === columnOrder.length - 1}
                            title="Move right"
                            aria-label={`Move ${meta.label} right`}
                            className={`rounded p-1 text-slate-500 hover:bg-violet-100 hover:text-violet-900 disabled:opacity-30 cursor-pointer ${FOCUS_RING_CLASS}`}
                          >
                            <ArrowRight className="h-3 w-3" aria-hidden="true" />
                          </button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>
            )}
          </div>
        </div>

        {/* Virtualized Scroll Viewport */}
        <div
          ref={attachScrollViewport}
          onScroll={handleScroll}
          role="grid"
          aria-label="SOC Security Events"
          data-testid="event-table-viewport"
          className="relative h-[460px] lg:h-[calc(100vh-385px)] min-h-[420px] w-full overflow-auto bg-white select-text"
        >
          <div style={{ minWidth: `${Math.max(totalWidth, 960)}px` }}>
            {/* Sticky Column Header */}
            <div className="sticky top-0 z-20 flex border-b border-slate-200 bg-slate-50 text-[11px] font-semibold uppercase tracking-wide text-slate-600">
              {table.getHeaderGroups().map((headerGroup) =>
                headerGroup.headers.map((header) => {
                  const pinnedLeft = pinnedLeftOffsets[header.column.id];
                  const isPinned = pinnedLeft !== undefined;
                  const isRight = RIGHT_ALIGNED_COLS.has(header.column.id);
                  return (
                    <div
                      key={header.id}
                      style={{
                        width: `${header.getSize()}px`,
                        minWidth: `${header.getSize()}px`,
                        position: isPinned ? 'sticky' : 'relative',
                        left: isPinned ? `${pinnedLeft}px` : undefined,
                        zIndex: isPinned ? 30 : 10,
                      }}
                      className={`group flex items-center border-r border-slate-200 px-3 py-2 ${
                        isRight ? 'justify-end text-right' : 'justify-between text-left'
                      } ${isPinned ? 'bg-slate-50 border-r-slate-300' : ''}`}
                    >
                      <span className="truncate">
                        {header.isPlaceholder
                          ? null
                          : flexRender(header.column.columnDef.header, header.getContext())}
                      </span>
                      <div
                        onMouseDown={header.getResizeHandler()}
                        onTouchStart={header.getResizeHandler()}
                        className="absolute right-0 top-0 h-full w-1.5 cursor-col-resize bg-transparent group-hover:bg-violet-500/50"
                        title="Drag to resize column"
                      />
                    </div>
                  );
                }),
              )}
            </div>

            {/* Table Body */}
            {rows.length === 0 ? (
              <div className="flex h-64 flex-col items-center justify-center gap-1.5 px-4 text-center text-xs text-slate-500">
                {isLoading ? (
                  <span>Searching telemetry events…</span>
                ) : searchFailed ? (
                  <div className="flex items-center gap-2 font-medium text-rose-800">
                    <AlertTriangle className="h-4 w-4 shrink-0" aria-hidden="true" />
                    <span>Search results are unavailable. Retry the query above.</span>
                  </div>
                ) : (
                  <span>No events match the selected time range and filters.</span>
                )}
              </div>
            ) : (
              <div
                style={{
                  height: `${rowVirtualizer.getTotalSize()}px`,
                  position: 'relative',
                  width: '100%',
                }}
              >
                {rowVirtualizer.getVirtualItems().map((virtualRow) => {
                  const row = rows[virtualRow.index];
                  const ev = row.original;
                  const isSelected = selectedEventId === ev.event_id;
                  return (
                    <div
                      key={row.id}
                      role="row"
                      tabIndex={0}
                      data-index={virtualRow.index}
                      data-event-id={ev.event_id}
                      aria-selected={isSelected}
                      onClick={() => onSelectEvent(ev)}
                      onKeyDown={(e) => handleRowKeyDown(e, virtualRow.index, ev)}
                      style={{
                        position: 'absolute',
                        top: 0,
                        left: 0,
                        width: '100%',
                        height: `${virtualRow.size}px`,
                        transform: `translateY(${virtualRow.start}px)`,
                      }}
                      className={`flex cursor-pointer items-center border-b border-slate-200 text-xs transition-colors ${FOCUS_RING_CLASS} ${
                        isSelected
                          ? 'bg-violet-50 ring-1 ring-inset ring-violet-600 font-medium'
                          : 'bg-white hover:bg-violet-50/50'
                      }`}
                    >
                      {row.getVisibleCells().map((cell) => {
                        const pinnedLeft = pinnedLeftOffsets[cell.column.id];
                        const isPinned = pinnedLeft !== undefined;
                        return (
                          <div
                            key={cell.id}
                            style={{
                              width: `${cell.column.getSize()}px`,
                              minWidth: `${cell.column.getSize()}px`,
                              position: isPinned ? 'sticky' : 'relative',
                              left: isPinned ? `${pinnedLeft}px` : undefined,
                              zIndex: isPinned ? 10 : 1,
                            }}
                            className={`overflow-hidden border-r border-slate-200 px-3 py-2 ${
                              isPinned
                                ? isSelected
                                  ? 'bg-violet-50 border-r-violet-200'
                                  : 'bg-white border-r-slate-200'
                                : ''
                            }`}
                          >
                            {flexRender(cell.column.columnDef.cell, cell.getContext())}
                          </div>
                        );
                      })}
                    </div>
                  );
                })}
              </div>
            )}
          </div>
        </div>
      </div>

      {/* Keyboard-accessible Full Parameter Popover Dialog */}
      {inspectedCell && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="full-cell-value-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-950/35 p-4"
          onClick={() => setInspectedCell(null)}
        >
          <div
            className="w-full max-w-xl rounded-md border border-violet-900/30 bg-white p-4 shadow-xl"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-2 border-b border-slate-200 pb-2.5">
              <div>
                <h4 id="full-cell-value-title" className="text-sm font-semibold text-slate-900">
                  {inspectedCell.label}
                </h4>
                <p className="mt-0.5 font-mono text-[11px] text-slate-500">
                  {inspectedCell.userName} · {inspectedCell.eventId}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setInspectedCell(null)}
                aria-label="Close full value viewer"
                className={`rounded p-1 text-slate-500 hover:bg-violet-50 hover:text-violet-900 cursor-pointer ${FOCUS_RING_CLASS}`}
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <pre className="mt-3 max-h-60 overflow-auto whitespace-pre-wrap break-all rounded border border-slate-200 bg-slate-50 p-3 font-mono text-xs text-slate-900">
              {inspectedCell.value}
            </pre>
            <div className="mt-3 flex justify-end gap-2">
              <Button
                type="button"
                variant="secondary"
                size="sm"
                icon={copiedInspected ? <Check className="h-3.5 w-3.5" /> : <Copy className="h-3.5 w-3.5" />}
                onClick={() => {
                  void navigator.clipboard?.writeText(inspectedCell.value);
                  setCopiedInspected(true);
                  setTimeout(() => setCopiedInspected(false), 1500);
                }}
              >
                {copiedInspected ? 'Copied' : 'Copy value'}
              </Button>
              <Button type="button" variant="primary" size="sm" onClick={() => setInspectedCell(null)} autoFocus>
                Close
              </Button>
            </div>
          </div>
        </div>
      )}
    </>
  );
};
