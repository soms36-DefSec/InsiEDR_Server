import { useEffect, useState } from 'react';
import { ErrorBoundary } from '../src/components/ui/ErrorBoundary';
import { EventTable } from '../src/features/log-explorer/EventTable';
import type { SecurityEvent } from '../src/types/soc';

declare global {
  interface Window {
    loadRows: (count: number) => void;
    breakView: () => void;
    selectedRow?: string;
  }
}

const records: SecurityEvent[] = Array.from({ length: 50_000 }, (_, idx) => ({
  event_id: `evt-${idx}`,
  payload_id: `pay-${idx}`,
  event_time: '2026-10-07T12:00:00.000Z',
  ingest_time: '2026-10-07T12:00:01.000Z',
  ingest_seq: idx + 1,
  endpoint_id: `EP-${idx}`,
  hostname: `HOST-${idx}`,
  user_name: `analyst-${idx}`,
  event_type: 'file',
  event_action: 'file_write',
  severity: 20,
  process_name: 'explorer.exe',
  file_path: `C:\\work\\file-${idx}.txt`,
  status: 'success',
  summary_preview: `Op=write, Artifact=file-${idx}.txt`,
}));

function BrokenView() {
  throw new Error('Controlled regression fixture');
  return null;
}

export function ViewportFixture() {
  const [events, setEvents] = useState<SecurityEvent[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [broken, setBroken] = useState(false);

  useEffect(() => {
    window.loadRows = (count: number) => setEvents(records.slice(0, count));
    window.breakView = () => setBroken(true);
  }, []);

  return (
    <ErrorBoundary>
      {broken ? (
        <BrokenView />
      ) : (
        <EventTable
          events={events}
          selectedEventId={selectedId}
          isLoading={false}
          onSelectEvent={(ev) => {
            window.selectedRow = ev.event_id;
            setSelectedId(ev.event_id);
          }}
          onScrollPositionChange={() => {}}
        />
      )}
    </ErrorBoundary>
  );
}
