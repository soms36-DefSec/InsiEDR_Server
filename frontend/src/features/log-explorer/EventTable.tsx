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
  Maximize2,
  Pin,
  RotateCcw,
  X,
} from 'lucide-react';
import { Badge } from '../../components/ui/Badge';
import { Button } from '../../components/ui/Button';
import { useWorkspaceStore } from '../../stores/workspace.store';
import { FOCUS_RING_CLASS } from '../../styles/monochrome';
import { SOC_TABLE_COLUMNS, type SecurityEvent } from './event.types';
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
  hostname: string;
}

const ROW_HEIGHT = 40;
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
      hostname: ev.hostname || ev.endpoint_id || 'Unknown',
    });
  }, []);

  const columns = useMemo<Array<LegacyColumnDef<SecurityEvent>>>(
    () => [
      {
        id: 'event_time',
        accessorKey: 'event_time',
        header: 'Event Timestamp',
        size: 175,
        minSize: 145,
        cell: ({ row }) => (
          <span className="block truncate font-mono text-xs text-black tabular-nums whitespace-nowrap">
            {formatDateTime(row.original.event_time)}
          </span>
        ),
      },
      {
        id: 'hostname',
        accessorKey: 'hostname',
        header: 'Endpoint Hostname',
        size: 155,
        minSize: 110,
        cell: ({ row }) => (
          <span
            className="block truncate font-mono text-xs font-medium text-black"
            title={row.original.hostname || row.original.endpoint_id || '—'}
          >
            {row.original.hostname || row.original.endpoint_id || '—'}
          </span>
        ),
      },
      {
        id: 'user_name',
        accessorKey: 'user_name',
        header: 'Username',
        size: 125,
        minSize: 90,
        cell: ({ row }) => (
          <span className="block truncate text-xs text-neutral-800" title={row.original.user_name || ''}>
            {row.original.user_name || '—'}
          </span>
        ),
      },
      {
        id: 'event_type',
        accessorKey: 'event_type',
        header: 'Event Category',
        size: 115,
        minSize: 85,
        cell: ({ row }) => (
          <span className="inline-flex max-w-full truncate rounded border border-neutral-300 bg-white px-1.5 py-0.5 font-mono text-[11px] font-medium text-black">
            {row.original.event_type || 'telemetry'}
          </span>
        ),
      },
      {
        id: 'event_action',
        accessorKey: 'event_action',
        header: 'Event Action',
        size: 155,
        minSize: 110,
        cell: ({ row }) => (
          <span className="block truncate text-xs text-black" title={row.original.event_action || ''}>
            {row.original.event_action || '—'}
          </span>
        ),
      },
      {
        id: 'severity',
        accessorKey: 'severity',
        header: 'Severity',
        size: 132,
        minSize: 110,
        cell: ({ row }) => {
          const sev = row.original.severity ?? 10;
          return (
            <div className="flex items-center justify-end gap-1.5">
              <Badge variant="risk" level={sev} size="sm" />
              <span className="w-6 text-right font-mono text-[11px] text-neutral-600 tabular-nums">
                {sev}
              </span>
            </div>
          );
        },
      },
      {
        id: 'process_name',
        accessorKey: 'process_name',
        header: 'Process Name',
        size: 165,
        minSize: 110,
        cell: ({ row }) => {
          const val = row.original.process_name || '';
          if (!val) return <span className="font-mono text-xs text-neutral-500">—</span>;
          return (
            <div className="flex min-w-0 items-center justify-between gap-1">
              <span className="min-w-0 flex-1 truncate font-mono text-xs text-black" title={val}>
                {val}
              </span>
              {val.length > 24 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    openFullValueModal('Process Name', val, row.original);
                  }}
                  aria-label={`View full process name for ${row.original.event_id}`}
                  title="View full value"
                  className={`shrink-0 rounded border border-neutral-300 bg-white p-0.5 text-neutral-700 hover:border-black hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  <Maximize2 className="h-2.5 w-2.5" aria-hidden="true" />
                </button>
              )}
            </div>
          );
        },
      },
      {
        id: 'file_path',
        accessorKey: 'file_path',
        header: 'Target File / Resource',
        size: 280,
        minSize: 160,
        cell: ({ row }) => {
          const val = row.original.file_path || row.original.summary_preview || '';
          if (!val) return <span className="font-mono text-xs text-neutral-500">—</span>;
          return (
            <div className="flex min-w-0 items-center justify-between gap-1.5">
              <span className="min-w-0 flex-1 truncate font-mono text-xs text-neutral-800" title={val}>
                {val}
              </span>
              {val.length > 34 && (
                <button
                  type="button"
                  onClick={(e) => {
                    e.stopPropagation();
                    openFullValueModal('Target File / Resource', val, row.original);
                  }}
                  aria-label={`View full target value for ${row.original.event_id}`}
                  title="View full value"
                  className={`shrink-0 rounded border border-neutral-300 bg-white px-1 py-0.5 text-[10px] font-medium text-black hover:border-black hover:bg-neutral-100 cursor-pointer ${FOCUS_RING_CLASS}`}
                >
                  Full
                </button>
              )}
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
          <span className="block truncate font-mono text-xs text-neutral-800 tabular-nums">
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
          <span className="block truncate font-mono text-xs text-neutral-700" title={row.original.file_hash || ''}>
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
          <span className="block truncate font-mono text-xs text-neutral-700" title={row.original.process_guid || ''}>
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
          <span className="block truncate font-mono text-xs text-neutral-700" title={row.original.usb_device_id || ''}>
            {row.original.usb_device_id || '—'}
          </span>
        ),
      },
      {
        id: 'ingest_time',
        accessorKey: 'ingest_time',
        header: 'Ingestion Timestamp',
        size: 175,
        minSize: 145,
        cell: ({ row }) => (
          <span className="block truncate text-right font-mono text-xs text-neutral-700 tabular-nums whitespace-nowrap">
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
          <span className="block truncate font-mono text-xs text-neutral-700" title={row.original.event_id}>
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
          <span className="block truncate font-mono text-xs text-neutral-700" title={row.original.correlation_id || ''}>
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
      <div className="flex flex-col overflow-hidden rounded-md border border-neutral-200 bg-white">
        {/* Column Configuration Header Bar */}
        <div className="flex flex-wrap items-center justify-between gap-2 border-b border-neutral-200 bg-neutral-50 px-4 py-2 text-xs">
          <div className="flex items-center gap-3">
            <span className="font-semibold text-black">
              Security Events ({visibleColumns.length} / {SOC_TABLE_COLUMNS.length} columns visible)
            </span>
            <span className="hidden text-[11px] text-neutral-600 md:inline">
              Select row or press Enter to inspect details
            </span>
          </div>
          <div className="relative">
            <button
              type="button"
              onClick={() => setColumnsMenuOpen((o) => !o)}
              aria-expanded={columnsMenuOpen}
              className={`inline-flex h-7 items-center gap-1.5 rounded border border-neutral-300 bg-white px-2.5 text-xs font-medium text-black hover:bg-neutral-100 cursor-pointer ${FOCUS_RING_CLASS}`}
            >
              <Columns3 className="h-3.5 w-3.5" aria-hidden="true" />
              <span>Customize columns</span>
            </button>

            {columnsMenuOpen && (
              <div className="absolute right-0 z-30 mt-2 w-80 max-w-[calc(100vw-2rem)] rounded-md border border-neutral-300 bg-white p-3">
                <div className="mb-2 flex items-center justify-between border-b border-neutral-200 pb-2">
                  <span className="font-semibold text-black">Columns · Show / Pin / Order</span>
                  <button
                    type="button"
                    onClick={resetColumns}
                    className={`inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-[11px] font-medium text-black hover:underline cursor-pointer ${FOCUS_RING_CLASS}`}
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
                        className="flex items-center justify-between rounded px-2 py-1 hover:bg-neutral-100"
                      >
                        <label className="flex flex-1 items-center gap-2 text-xs text-black cursor-pointer">
                          <input
                            type="checkbox"
                            checked={visible}
                            onChange={() => toggleColumnVisibility(colId)}
                            className="accent-black"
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
                                ? 'bg-black text-white'
                                : 'text-neutral-600 hover:bg-neutral-200 hover:text-black'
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
                            className={`rounded p-1 text-neutral-600 hover:bg-neutral-200 hover:text-black disabled:opacity-30 cursor-pointer ${FOCUS_RING_CLASS}`}
                          >
                            <ArrowLeft className="h-3 w-3" aria-hidden="true" />
                          </button>
                          <button
                            type="button"
                            onClick={() => moveColumn(colId, 1)}
                            disabled={idx === columnOrder.length - 1}
                            title="Move right"
                            aria-label={`Move ${meta.label} right`}
                            className={`rounded p-1 text-neutral-600 hover:bg-neutral-200 hover:text-black disabled:opacity-30 cursor-pointer ${FOCUS_RING_CLASS}`}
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
          className="relative h-[460px] lg:h-[calc(100vh-355px)] min-h-[460px] w-full overflow-auto bg-white select-text"
        >
          <div style={{ minWidth: `${Math.max(totalWidth, 960)}px` }}>
            {/* Sticky Column Header */}
            <div className="sticky top-0 z-20 flex border-b border-neutral-300 bg-neutral-50 text-[11px] font-semibold uppercase tracking-wide text-neutral-700">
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
                      className={`group flex items-center border-r border-neutral-200 px-3 py-2 ${
                        isRight ? 'justify-end text-right' : 'justify-between text-left'
                      } ${isPinned ? 'bg-neutral-50 border-r-neutral-300' : ''}`}
                    >
                      <span className="truncate">
                        {header.isPlaceholder
                          ? null
                          : flexRender(header.column.columnDef.header, header.getContext())}
                      </span>
                      <div
                        onMouseDown={header.getResizeHandler()}
                        onTouchStart={header.getResizeHandler()}
                        className="absolute right-0 top-0 h-full w-1.5 cursor-col-resize bg-transparent group-hover:bg-black/40"
                        title="Drag to resize column"
                      />
                    </div>
                  );
                }),
              )}
            </div>

            {/* Table Body */}
            {rows.length === 0 ? (
              <div className="flex h-64 flex-col items-center justify-center gap-1.5 px-4 text-center text-xs text-neutral-600">
                {isLoading ? (
                  <span>Searching telemetry events…</span>
                ) : searchFailed ? (
                  <div className="flex items-center gap-2 font-medium text-black">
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
                      className={`flex cursor-pointer items-center border-b border-neutral-200 text-xs transition-colors ${FOCUS_RING_CLASS} ${
                        isSelected
                          ? 'bg-neutral-100 ring-1 ring-inset ring-black font-medium'
                          : 'bg-white hover:bg-neutral-50'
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
                            className={`overflow-hidden border-r border-neutral-200 px-3 py-2 ${
                              isPinned
                                ? isSelected
                                  ? 'bg-neutral-100 border-r-neutral-300'
                                  : 'bg-white border-r-neutral-300'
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

      {/* Keyboard-accessible Full Value Popover Dialog for Long Strings */}
      {inspectedCell && (
        <div
          role="dialog"
          aria-modal="true"
          aria-labelledby="full-cell-value-title"
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/35 p-4"
          onClick={() => setInspectedCell(null)}
        >
          <div
            className="w-full max-w-xl rounded-md border border-black bg-white p-4"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="flex items-start justify-between gap-2 border-b border-neutral-200 pb-2.5">
              <div>
                <h4 id="full-cell-value-title" className="text-sm font-semibold text-black">
                  {inspectedCell.label}
                </h4>
                <p className="mt-0.5 font-mono text-[11px] text-neutral-600">
                  {inspectedCell.hostname} · {inspectedCell.eventId}
                </p>
              </div>
              <button
                type="button"
                onClick={() => setInspectedCell(null)}
                aria-label="Close full value viewer"
                className={`rounded p-1 text-neutral-600 hover:bg-neutral-100 hover:text-black cursor-pointer ${FOCUS_RING_CLASS}`}
              >
                <X className="h-4 w-4" aria-hidden="true" />
              </button>
            </div>
            <pre className="mt-3 max-h-60 overflow-auto whitespace-pre-wrap break-all rounded border border-neutral-200 bg-neutral-50 p-3 font-mono text-xs text-black">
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
