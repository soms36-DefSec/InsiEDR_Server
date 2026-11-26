import React, { useCallback, useMemo, useRef, useState } from 'react';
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
import { ArrowLeft, ArrowRight, Columns3, Pin, RotateCcw } from 'lucide-react';
import { useWorkspaceStore } from '../../stores/workspace.store';
import {
  SOC_TABLE_COLUMNS,
  severityBadgeClass,
  severityLabel,
  type SecurityEvent,
} from './event.types';
import { formatDateTime } from '../../utils/formatters';

export interface EventTableProps {
  events: SecurityEvent[];
  selectedEventId: string | null;
  isLoading: boolean;
  onSelectEvent: (event: SecurityEvent) => void;
  onScrollPositionChange: (isAtTop: boolean) => void;
  onNearBottom?: () => void;
  onViewportReady?: (el: HTMLDivElement | null) => void;
}

const ROW_HEIGHT = 40;

export const EventTable: React.FC<EventTableProps> = ({
  events,
  selectedEventId,
  isLoading,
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

  const columns = useMemo<Array<LegacyColumnDef<SecurityEvent>>>(
    () => [
      {
        id: 'event_time',
        accessorKey: 'event_time',
        header: 'Event Timestamp',
        size: 175,
        minSize: 130,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-700">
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
          <span className="font-mono text-xs font-medium text-slate-900">
            {row.original.hostname || row.original.endpoint_id || '—'}
          </span>
        ),
      },
      {
        id: 'user_name',
        accessorKey: 'user_name',
        header: 'Username',
        size: 130,
        minSize: 90,
        cell: ({ row }) => (
          <span className="text-xs text-slate-700">{row.original.user_name || '—'}</span>
        ),
      },
      {
        id: 'event_type',
        accessorKey: 'event_type',
        header: 'Event Category',
        size: 115,
        minSize: 85,
        cell: ({ row }) => (
          <span className="inline-flex rounded border border-slate-200 bg-slate-50 px-1.5 py-0.5 font-mono text-[11px] font-medium text-slate-700">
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
          <span className="text-xs text-slate-800">{row.original.event_action || '—'}</span>
        ),
      },
      {
        id: 'severity',
        accessorKey: 'severity',
        header: 'Severity',
        size: 95,
        minSize: 80,
        cell: ({ row }) => {
          const sev = row.original.severity ?? 10;
          return (
            <span
              className={`inline-flex rounded border px-1.5 py-0.5 text-[11px] font-semibold ${severityBadgeClass(sev)}`}
            >
              {severityLabel(sev)}
            </span>
          );
        },
      },
      {
        id: 'process_name',
        accessorKey: 'process_name',
        header: 'Process Name',
        size: 150,
        minSize: 100,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-800">
            {row.original.process_name || '—'}
          </span>
        ),
      },
      {
        id: 'file_path',
        accessorKey: 'file_path',
        header: 'Target File / Resource',
        size: 260,
        minSize: 140,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-700" title={row.original.file_path || row.original.summary_preview || ''}>
            {row.original.file_path || row.original.summary_preview || '—'}
          </span>
        ),
      },
      {
        id: 'dest_ip',
        accessorKey: 'dest_ip',
        header: 'Destination IP',
        size: 140,
        minSize: 100,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-700">{row.original.dest_ip || '—'}</span>
        ),
      },
      {
        id: 'file_hash',
        accessorKey: 'file_hash',
        header: 'File Hash',
        size: 190,
        minSize: 120,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-600">{row.original.file_hash || '—'}</span>
        ),
      },
      {
        id: 'process_guid',
        accessorKey: 'process_guid',
        header: 'Process GUID',
        size: 180,
        minSize: 120,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-600">{row.original.process_guid || '—'}</span>
        ),
      },
      {
        id: 'usb_device_id',
        accessorKey: 'usb_device_id',
        header: 'USB Device ID',
        size: 150,
        minSize: 100,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-600">{row.original.usb_device_id || '—'}</span>
        ),
      },
      {
        id: 'ingest_time',
        accessorKey: 'ingest_time',
        header: 'Ingestion Timestamp',
        size: 175,
        minSize: 130,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-500">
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
          <span className="font-mono text-xs text-slate-500">{row.original.event_id}</span>
        ),
      },
      {
        id: 'correlation_id',
        accessorKey: 'correlation_id',
        header: 'Correlation ID',
        size: 170,
        minSize: 110,
        cell: ({ row }) => (
          <span className="font-mono text-xs text-slate-500">{row.original.correlation_id || '—'}</span>
        ),
      },
    ],
    [],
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
    <div className="flex flex-col overflow-hidden rounded-lg border border-slate-200 bg-white shadow-[0_1px_2px_rgba(0,0,0,0.03)]">
      {/* Column bar */}
      <div className="flex items-center justify-between border-b border-slate-200 bg-slate-50/70 px-4 py-2 text-xs">
        <span className="font-semibold text-slate-700">
          Security Events ({visibleColumns.length} / {SOC_TABLE_COLUMNS.length} columns visible)
        </span>
        <div className="relative">
          <button
            type="button"
            onClick={() => setColumnsMenuOpen((o) => !o)}
            className="inline-flex items-center gap-1.5 rounded border border-slate-200 bg-white px-2.5 py-1 font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <Columns3 className="h-3.5 w-3.5" />
            Customize columns
          </button>

          {columnsMenuOpen && (
            <div className="absolute right-0 z-30 mt-2 w-80 rounded-lg border border-slate-200 bg-white p-3 shadow-xl">
              <div className="mb-2 flex items-center justify-between border-b border-slate-100 pb-2">
                <span className="font-semibold text-slate-900">Columns · Show / Pin / Order</span>
                <button
                  type="button"
                  onClick={resetColumns}
                  className="inline-flex items-center gap-1 text-[11px] font-medium text-blue-700 hover:underline cursor-pointer"
                >
                  <RotateCcw className="h-3 w-3" />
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
                      className="flex items-center justify-between rounded px-2 py-1 hover:bg-slate-50"
                    >
                      <label className="flex flex-1 items-center gap-2 text-xs text-slate-800 cursor-pointer">
                        <input
                          type="checkbox"
                          checked={visible}
                          onChange={() => toggleColumnVisibility(colId)}
                        />
                        <span className="truncate">{meta.label}</span>
                      </label>
                      <div className="flex items-center gap-1">
                        <button
                          type="button"
                          onClick={() => togglePinColumn(colId)}
                          title={pinned ? 'Unpin column' : 'Pin column left'}
                          className={`rounded p-1 cursor-pointer ${
                            pinned ? 'bg-blue-50 text-blue-700' : 'text-slate-400 hover:text-slate-700'
                          }`}
                        >
                          <Pin className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => moveColumn(colId, -1)}
                          disabled={idx === 0}
                          title="Move left"
                          className="rounded p-1 text-slate-400 hover:text-slate-700 disabled:opacity-30 cursor-pointer"
                        >
                          <ArrowLeft className="h-3 w-3" />
                        </button>
                        <button
                          type="button"
                          onClick={() => moveColumn(colId, 1)}
                          disabled={idx === columnOrder.length - 1}
                          title="Move right"
                          className="rounded p-1 text-slate-400 hover:text-slate-700 disabled:opacity-30 cursor-pointer"
                        >
                          <ArrowRight className="h-3 w-3" />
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

      {/* Virtualized scroll viewport */}
      <div
        ref={attachScrollViewport}
        onScroll={handleScroll}
        role="grid"
        aria-label="SOC Security Events"
        data-testid="event-table-viewport"
        className="relative h-[520px] w-full overflow-auto select-text"
      >
        <div style={{ minWidth: `${Math.max(totalWidth, 960)}px` }}>
          {/* Sticky Header */}
          <div className="sticky top-0 z-20 flex border-b border-slate-200 bg-slate-100 text-left text-[11px] font-semibold uppercase tracking-wide text-slate-600">
            {table.getHeaderGroups().map((headerGroup) =>
              headerGroup.headers.map((header) => {
                const pinnedLeft = pinnedLeftOffsets[header.column.id];
                const isPinned = pinnedLeft !== undefined;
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
                    className={`group flex items-center justify-between border-r border-slate-200/80 px-3 py-2 ${
                      isPinned ? 'bg-slate-100 shadow-[1px_0_0_#e2e8f0]' : ''
                    }`}
                  >
                    <span className="truncate">
                      {header.isPlaceholder
                        ? null
                        : flexRender(header.column.columnDef.header, header.getContext())}
                    </span>
                    <div
                      onMouseDown={header.getResizeHandler()}
                      onTouchStart={header.getResizeHandler()}
                      className="absolute right-0 top-0 h-full w-1.5 cursor-col-resize bg-transparent group-hover:bg-blue-400/60"
                      title="Drag to resize column"
                    />
                  </div>
                );
              }),
            )}
          </div>

          {/* Body */}
          {rows.length === 0 ? (
            <div className="flex h-64 items-center justify-center text-sm text-slate-500">
              {isLoading
                ? 'Searching telemetry events…'
                : 'No events match the selected time range and filters.'}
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
                    className={`flex cursor-pointer items-center border-b border-slate-100 text-xs transition-colors ${
                      isSelected
                        ? 'bg-blue-50/90 hover:bg-blue-50'
                        : virtualRow.index % 2 === 0
                          ? 'bg-white hover:bg-slate-50'
                          : 'bg-slate-50/40 hover:bg-slate-50'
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
                          className={`truncate border-r border-slate-100/80 px-3 py-2 ${
                            isPinned
                              ? isSelected
                                ? 'bg-blue-50 shadow-[1px_0_0_#e2e8f0]'
                                : 'bg-white shadow-[1px_0_0_#e2e8f0]'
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
  );
};
