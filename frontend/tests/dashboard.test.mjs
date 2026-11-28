import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import { chromium } from 'playwright';

const root = fileURLToPath(new URL('../', import.meta.url));
const reports = fileURLToPath(new URL('../../reports/dashboard-audit/', import.meta.url));
let server, browser, base;

const DEFAULT_SESSION = {
  authenticated: true,
  auth_required: true,
  actor: 'operator:soc-lead',
  analyst_id: 'analyst-1',
  tenant_id: '6b92290b-4bb1-5b8d-835b-606fb4e55a40',
  roles: ['soc_analyst'],
  permissions: [
    'events:read',
    'events:search_payload',
    'endpoints:read',
    'alerts:read',
    'alerts:write',
    'saved_views:read',
    'saved_views:write',
    'exports:create',
    'exports:read',
    'health:read',
  ],
};

function makeSystemHealth() {
  return {
    ok: true,
    status: 'healthy',
    checked_at: Date.now() / 1000,
    telemetry_backend: 'clickhouse',
    log_ingestion_enabled: true,
    detection_pipeline_enabled: true,
    databases: {
      postgres: { status: 'ok' },
      clickhouse: { status: 'ok', running_merges: 1, max_active_parts: 12 },
      redis: { status: 'ok' },
    },
    ingestion: {
      in_flight: 0,
      committed_events_total: 12500,
      accepted_events_total: 12500,
      duplicate_events_total: 0,
      rejected_batches_total: 0,
      sequence_gaps_total: 0,
      throttled_total: 0,
      oldest_queued_seconds: 0.4,
      pending_outbox: 0,
      dlq: { files: 0, bytes: 0 },
    },
    resources: {
      disk_used_percent: 34.2,
      disk_free_bytes: 100_000_000_000,
      ram_used_percent: 48.5,
      queue_backend: 'RedisTaskQueue',
    },
    endpoints: { total: 500, online: 487, offline: 13 },
    watermark: {
      tenant_id: DEFAULT_SESSION.tenant_id,
      watermark: 'replicated-500',
      ingest_seq: 500,
      committed_seq: 500,
      replicated_seq: 500,
      backend: 'clickhouse',
    },
    query_scheduler: {
      global_budget: 4,
      global_active: 1,
      active_by_class: { recent_endpoint_search: 1 },
      limits_by_class: { recent_endpoint_search: 2, dashboard_aggregate: 2, fleet_historical_search: 1 },
    },
    alerts: [],
  };
}

before(async () => {
  await mkdir(reports, { recursive: true });
  server = await createServer({ root, server: { host: '127.0.0.1', port: 0 }, logLevel: 'error' });
  await server.listen();
  base = server.resolvedUrls.local[0];
  const channel = process.env.PLAYWRIGHT_CHANNEL || (process.platform === 'win32' ? 'msedge' : undefined);
  try {
    browser = await chromium.launch({ headless: true, ...(channel ? { channel } : {}) });
  } catch {
    browser = await chromium.launch({ headless: true });
  }
});

after(async () => {
  await browser?.close();
  await server?.close();
});

test('operator session gates the SOC console and signs out cleanly', async () => {
  const page = await browser.newPage();
  let authenticated = false;

  await page.routeWebSocket('**/ws/soc*', (route) => {
    route.send(
      JSON.stringify({
        version: 1,
        type: 'heartbeat',
        sequence: 1,
        scope: 'tenant',
        tenant_id: DEFAULT_SESSION.tenant_id,
        server_time: new Date().toISOString(),
      }),
    );
  });

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/session') {
      if (route.request().method() === 'POST') authenticated = true;
      if (route.request().method() === 'DELETE') authenticated = false;
      await route.fulfill({ json: { ...DEFAULT_SESSION, authenticated } });
    } else if (url.pathname === '/api/v1/system/health') {
      await route.fulfill({ json: makeSystemHealth() });
    } else if (url.pathname === '/api/v1/events/search') {
      await route.fulfill({
        json: {
          items: [],
          pagination: { next_cursor: null, has_more: false, snapshot: 'snap-1' },
          meta: {
            query_time_ms: 8,
            partial: false,
            data_lag_ms: 400,
            snapshot_seq: 1,
            latest_seq: 1,
            watermark: 'commit-1',
            backend: 'postgres',
          },
        },
      });
    } else if (url.pathname === '/api/v1/events/histogram') {
      await route.fulfill({ json: { interval: '1m', start: '', end: '', total_events: 0, buckets: [] } });
    } else if (url.pathname === '/api/v1/events/facets') {
      await route.fulfill({ json: { event_types: [], hostnames: [], users: [], statuses: [], processes: [] } });
    } else if (url.pathname === '/api/v1/alerts') {
      await route.fulfill({ json: { items: [], counts: { critical: 0, high: 0, medium: 0, low: 0, open: 0 } } });
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });

  try {
    await page.goto(base);
    await page.getByRole('heading', { name: 'InsiEDR SOC Console' }).waitFor();
    await page.getByLabel('Operator API Key').fill('test-soc-operator-key');
    await page.getByRole('button', { name: 'Sign In' }).click();
    await page.getByRole('heading', { name: 'Log Explorer' }).waitFor();
    await page.getByRole('button', { name: 'Sign out' }).click();
    await page.getByRole('heading', { name: 'InsiEDR SOC Console' }).waitFor();
  } finally {
    await page.close();
  }
});

test('WS /ws/soc answers heartbeat, coalesces telemetry bursts, reconnects with sequence, and reconciles resync', async () => {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const wsFramesSentByClient = [];
  const wsUrls = [];
  const sockets = [];
  let searchCount = 0;
  let watermarkCalls = 0;
  let version = 1;

  await page.routeWebSocket('**/ws/soc*', (route) => {
    wsUrls.push(route.url());
    sockets.push(route);
    route.onMessage((raw) => {
      wsFramesSentByClient.push(JSON.parse(raw));
    });
    route.send(
      JSON.stringify({
        version: 1,
        type: 'heartbeat',
        sequence: 10,
        scope: 'tenant',
        tenant_id: DEFAULT_SESSION.tenant_id,
        server_time: new Date().toISOString(),
        nonce: 'hb-nonce-1',
      }),
    );
  });

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/session') {
      await route.fulfill({ json: DEFAULT_SESSION });
    } else if (url.pathname === '/api/v1/events/search') {
      searchCount += 1;
      await route.fulfill({
        json: {
          items: [
            {
              event_id: `evt-v${version}`,
              payload_id: `pid-v${version}`,
              event_time: '2026-11-25T10:00:00.000Z',
              ingest_time: '2026-11-25T10:00:01.000Z',
              ingest_seq: version,
              endpoint_id: 'ep-1',
              hostname: `LIVE-HOST-V${version}`,
              user_name: 'alice',
              event_type: 'process',
              event_action: 'process_created',
              severity: 20,
              process_name: 'pwsh.exe',
              status: 'success',
              summary_preview: `Run v${version}`,
            },
          ],
          pagination: { next_cursor: null, has_more: false, snapshot: `snap-${version}` },
          meta: {
            query_time_ms: 12,
            partial: false,
            data_lag_ms: 500,
            snapshot_seq: version,
            latest_seq: version,
            watermark: `commit-${version}`,
            backend: 'clickhouse',
          },
        },
      });
    } else if (url.pathname === '/api/v1/events/watermark') {
      watermarkCalls += 1;
      await route.fulfill({
        json: {
          tenant_id: DEFAULT_SESSION.tenant_id,
          watermark: 'commit-99',
          ingest_seq: 99,
          committed_seq: 99,
          replicated_seq: 99,
          backend: 'clickhouse',
        },
      });
    } else if (url.pathname === '/api/v1/events/histogram') {
      await route.fulfill({ json: { interval: '1m', start: '', end: '', total_events: 1, buckets: [] } });
    } else if (url.pathname === '/api/v1/events/facets') {
      await route.fulfill({ json: { event_types: [], hostnames: [], users: [], statuses: [], processes: [] } });
    } else if (url.pathname === '/api/v1/system/health') {
      await route.fulfill({ json: makeSystemHealth() });
    } else if (url.pathname === '/api/v1/alerts') {
      await route.fulfill({ json: { items: [], counts: { critical: 0, high: 0, medium: 0, low: 0, open: 0 } } });
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });

  try {
    await page.goto(base);
    await page.getByText('LIVE-HOST-V1', { exact: true }).waitFor();
    await page.getByTestId('ws-status-indicator').filter({ hasText: 'Live' }).waitFor();
    await page.getByTestId('live-pause-toggle').filter({ hasText: 'Stream live · Pause' }).waitFor();

    // Heartbeat ACK verified
    await page.waitForTimeout(50);
    assert.deepEqual(wsFramesSentByClient, [{ type: 'heartbeat_ack', nonce: 'hb-nonce-1' }]);

    // Rapid burst of 40 notifications should coalesce and never execute 40 searches
    const countBeforeBurst = searchCount;
    version = 2;
    const sock = sockets[0];
    for (let i = 1; i <= 40; i += 1) {
      sock.send(
        JSON.stringify({
          version: 1,
          type: 'telemetry.available',
          sequence: 10 + i,
          scope: 'tenant',
          tenant_id: DEFAULT_SESSION.tenant_id,
          server_time: new Date().toISOString(),
          watermark: `commit-${10 + i}`,
          committed_events: 1,
        }),
      );
    }
    await page.getByText('LIVE-HOST-V2', { exact: true }).waitFor();
    assert.ok(searchCount - countBeforeBurst <= 2, `Expected coalesced queries, got ${searchCount - countBeforeBurst}`);

    // Reconnect sends last_sequence and handles resync.required
    await sock.close({ code: 1012 });
    await page.waitForFunction((n) => n === 1, undefined, { timeout: 4000 }).catch(() => {});
    await page.waitForTimeout(1800);
    assert.ok(sockets.length >= 2, 'Expected WS reconnect');
    assert.ok(wsUrls.at(-1).includes('last_sequence=50'), `Expected last_sequence=50 in ${wsUrls.at(-1)}`);

    sockets.at(-1).send(
      JSON.stringify({
        version: 1,
        type: 'resync.required',
        reason: 'sequence_gap',
        sequence: 99,
        scope: 'tenant',
        tenant_id: DEFAULT_SESSION.tenant_id,
        server_time: new Date().toISOString(),
      }),
    );
    await page.waitForTimeout(250);
    assert.ok(watermarkCalls >= 1, 'Expected watermark reconciliation after resync.required');
  } finally {
    await page.close();
  }
});

test('50,000 rows: virtualized EventTable bounded DOM, smooth scroll, keyboard selection, and ErrorBoundary', async () => {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  try {
    await page.goto(`${base}tests/viewport.html`);
    await page.getByText('No events match', { exact: false }).waitFor();
    await page.evaluate(() => window.loadRows(50000));
    const viewport = page.getByTestId('event-table-viewport');
    await viewport.waitFor();

    // Virtualizer keeps rendered rows bounded even with 50k items
    assert.ok((await page.getByRole('row').count()) < 40);

    const frames = await viewport.evaluate(async (element) => {
      const deltas = [];
      let prev = performance.now();
      for (let i = 0; i < 60; i += 1) {
        await new Promise(requestAnimationFrame);
        const now = performance.now();
        deltas.push(now - prev);
        prev = now;
        element.scrollTop = i * 32000;
      }
      element.scrollTop = element.scrollHeight;
      return deltas.slice(3);
    });

    await page.getByText('HOST-49999', { exact: true }).waitFor();
    assert.ok((await page.getByRole('row').count()) < 40);

    frames.sort((a, b) => a - b);
    await writeFile(
      `${reports}/viewport-metrics.json`,
      JSON.stringify(
        {
          rows: 50000,
          domRows: await page.getByRole('row').count(),
          frameP50Ms: frames[Math.floor(frames.length * 0.5)],
          frameP95Ms: frames[Math.floor(frames.length * 0.95)],
          browser: browser.version(),
        },
        null,
        2,
      ),
    );

    await page.evaluate(() => window.loadRows(10));
    await page.getByText('HOST-9', { exact: true }).waitFor();
    await page.getByRole('row').filter({ hasText: 'HOST-9' }).press('Enter');
    assert.equal(await page.evaluate(() => window.selectedRow), 'evt-9');

    await page.evaluate(() => window.breakView());
    await page.getByRole('alert').waitFor();
  } finally {
    await page.close();
  }
});

test('investigation pause, safe EventDetailsDrawer XSS immunity, pivots, and 401 workspace preservation', async () => {
  const page = await browser.newPage({ viewport: { width: 1600, height: 1000 } });
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));

  let socket;
  let searchRequests = [];
  let sessionExpired = false;
  let activeHost = 'USB-HOST-1';

  await page.routeWebSocket('**/ws/soc*', (route) => {
    socket = route;
    route.send(
      JSON.stringify({
        version: 1,
        type: 'heartbeat',
        sequence: 1,
        scope: 'tenant',
        tenant_id: DEFAULT_SESSION.tenant_id,
        server_time: new Date().toISOString(),
      }),
    );
  });

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/session') {
      await route.fulfill({ json: DEFAULT_SESSION });
    } else if (url.pathname === '/api/v1/events/search') {
      if (sessionExpired) {
        await route.fulfill({ status: 401, json: { detail: 'Session expired' } });
        return;
      }
      const body = route.request().postDataJSON();
      searchRequests.push(body);
      const host = body?.filters?.hostname || activeHost;
      await route.fulfill({
        json: {
          items: [
            {
              event_id: 'evt-usb-1',
              payload_id: 'pid-usb-1',
              event_time: '2026-11-25T10:00:05.000Z',
              ingest_time: '2026-11-25T10:00:06.000Z',
              ingest_seq: 100,
              endpoint_id: 'ep-usb',
              hostname: host,
              user_name: 'alice',
              event_type: 'usb',
              event_action: 'usb_connected',
              severity: 70,
              process_name: 'explorer.exe',
              file_path: 'E:\\payroll.xlsx',
              status: 'warning',
              summary_preview: 'Removable drive file copy',
            },
          ],
          pagination: { next_cursor: null, has_more: false, snapshot: 'snap-100' },
          meta: {
            query_time_ms: 9,
            partial: false,
            data_lag_ms: 400,
            snapshot_seq: 100,
            latest_seq: 100,
            watermark: 'commit-100',
            backend: 'clickhouse',
          },
        },
      });
    } else if (url.pathname === '/api/v1/events/evt-usb-1') {
      await route.fulfill({
        json: {
          event_id: 'evt-usb-1',
          payload_id: 'pid-usb-1',
          event_time: '2026-11-25T10:00:05.000Z',
          ingest_time: '2026-11-25T10:00:06.000Z',
          ingest_seq: 100,
          endpoint_id: 'ep-usb',
          hostname: 'USB-HOST-1',
          user_name: 'alice',
          event_type: 'usb',
          event_action: 'usb_connected',
          severity: 70,
          process_name: 'explorer.exe',
          file_path: 'E:\\payroll.xlsx',
          status: 'warning',
          summary_preview: 'Removable drive file copy',
          payload: { malicious: '<script>window.__xss_ran=true</script>', usb_id: 'USB-999' },
          features: {},
          risk: {},
          related_events: [],
        },
      });
    } else if (url.pathname === '/api/v1/events/histogram') {
      await route.fulfill({
        json: {
          interval: '1m',
          start: '2026-11-25T09:45:00Z',
          end: '2026-11-25T10:00:00Z',
          total_events: 1,
          buckets: [{ timestamp: '2026-11-25T10:00:00Z', count: 1 }],
        },
      });
    } else if (url.pathname === '/api/v1/events/facets') {
      await route.fulfill({
        json: {
          event_types: [{ value: 'usb', count: 1 }],
          hostnames: [{ value: 'USB-HOST-1', count: 1 }],
          users: [{ value: 'alice', count: 1 }],
          statuses: [],
          processes: [],
        },
      });
    } else if (url.pathname === '/api/v1/system/health') {
      await route.fulfill({ json: makeSystemHealth() });
    } else if (url.pathname === '/api/v1/alerts') {
      await route.fulfill({
        json: {
          items: [
            {
              alert_id: 'alt-1',
              hostname: 'USB-HOST-1',
              user_name: 'alice',
              severity: 'HIGH',
              risk_score: 82,
              summary: 'USB exfiltration detected',
              status: 'open',
              created_at: '2026-11-25T10:00:05Z',
            },
          ],
          counts: { critical: 0, high: 1, medium: 0, low: 0, open: 1 },
        },
      });
    } else if (url.pathname === '/api/v1/endpoints') {
      await route.fulfill({
        json: {
          items: [
            {
              endpoint_id: 'ep-usb',
              agent_id: 'ep-usb',
              hostname: 'USB-HOST-1',
              user_name: 'alice',
              status: 'online',
              risk_level: 'HIGH',
              risk_score: 82,
              last_seen_at: '2026-11-25T10:00:05Z',
            },
          ],
          summary: { total: 1, online: 1, offline: 0 },
        },
      });
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });

  try {
    await page.goto(base);
    await page.getByText('USB-HOST-1', { exact: true }).first().waitFor();

    // Selecting row opens EventDetailsDrawer without reloading table and pauses stream
    await page.getByRole('row').filter({ hasText: 'USB-HOST-1' }).first().click();
    await page.getByText('Event Evidence Drawer', { exact: true }).waitFor();
    await page.getByText('<script>window.__xss_ran=true</script>', { exact: false }).waitFor();
    assert.equal(await page.evaluate(() => window.__xss_ran), undefined);

    // Emit incoming telemetry while drawer/paused -> buffered into Jump to Latest without losing table
    activeHost = 'SHOULD-NOT-REPLACE-YET';
    socket.send(
      JSON.stringify({
        version: 1,
        type: 'telemetry.available',
        sequence: 2,
        scope: 'tenant',
        tenant_id: DEFAULT_SESSION.tenant_id,
        server_time: new Date().toISOString(),
        watermark: 'commit-105',
        committed_events: 5,
      }),
    );
    await page.getByTestId('jump-to-latest-btn').waitFor();
    assert.equal(await page.getByText('SHOULD-NOT-REPLACE-YET').count(), 0);

    // Filter Host pivot scopes next query via URL params and closes drawer
    await Promise.all([
      page.waitForRequest(
        (req) =>
          req.url().includes('/api/v1/events/search') &&
          req.postDataJSON()?.filters?.hostname === 'USB-HOST-1',
      ),
      page.getByRole('button', { name: 'Filter Host' }).click(),
    ]);
    await page.waitForFunction(() => window.location.search.includes('hostname=USB-HOST-1'));
    assert.equal(searchRequests.at(-1).filters.hostname, 'USB-HOST-1');

    // Navigate cleanly across Overview, Endpoints, Detections, Storage Health
    await page.getByRole('link', { name: 'SOC Overview', exact: true }).click();
    await page.getByText('487 / 500').first().waitFor();

    await page.getByRole('link', { name: 'Endpoints', exact: true }).click();
    await page.getByText('Enrolled Fleet').waitFor();

    await page.getByRole('link', { name: 'Detections', exact: true }).click();
    await page.getByText('USB exfiltration detected').waitFor();

    await page.getByRole('link', { name: 'Storage Health', exact: true }).click();
    await page.getByText('HDD-Aware Query Scheduler Budgets').waitFor();

    // Return to Log Explorer and test non-destructive 401 session expiry preservation
    activeHost = 'USB-HOST-1';
    await page.getByRole('link', { name: 'Log Explorer', exact: true }).click();
    await page.getByText('USB-HOST-1', { exact: true }).first().waitFor();
    sessionExpired = true;
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await page.getByRole('heading', { name: 'Session Expired — Re-authenticate' }).waitFor();
    // Loaded rows remain preserved underneath modal!
    await page.getByText('USB-HOST-1', { exact: true }).first().waitFor();

    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
});

test('monochrome workspace, long values, empty state, keyboard navigation, SOC Matrix, desktop & narrow viewports', async () => {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));

  const longFilePath =
    'C:\\Users\\alice.johnson\\AppData\\Local\\Temp\\Staging\\VeryLongDirectorySegmentAlphaBetaGammaDelta\\sensitive_customer_export_archive_2026_final_v2.xlsx';
  const longProcessName = 'custom_enterprise_telemetry_forwarder_worker_service_x64.exe';
  let emptyMode = false;

  await page.routeWebSocket('**/ws/soc*', (route) => {
    route.send(
      JSON.stringify({
        version: 1,
        type: 'heartbeat',
        sequence: 1,
        scope: 'tenant',
        tenant_id: DEFAULT_SESSION.tenant_id,
        server_time: new Date().toISOString(),
      }),
    );
  });

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/session') {
      await route.fulfill({ json: DEFAULT_SESSION });
    } else if (url.pathname === '/api/v1/system/health') {
      await route.fulfill({ json: makeSystemHealth() });
    } else if (url.pathname === '/api/v1/events/search') {
      await route.fulfill({
        json: {
          items: emptyMode
            ? []
            : [
                {
                  event_id: 'evt-long-1',
                  payload_id: 'pid-long-1',
                  event_time: '2026-11-25T10:15:30.000Z',
                  ingest_time: '2026-11-25T10:15:31.000Z',
                  ingest_seq: 777,
                  endpoint_id: 'ep-long',
                  hostname: 'WIN-FINANCE-09',
                  user_name: 'alice',
                  event_type: 'file',
                  event_action: 'file_copied',
                  severity: 88,
                  process_name: longProcessName,
                  file_path: longFilePath,
                  status: 'warning',
                  summary_preview: longFilePath,
                },
              ],
          pagination: { next_cursor: null, has_more: false, snapshot: 'snap-long' },
          meta: {
            query_time_ms: 11,
            partial: false,
            data_lag_ms: 350,
            snapshot_seq: 777,
            latest_seq: 777,
            watermark: 'commit-777',
            backend: 'clickhouse',
          },
        },
      });
    } else if (url.pathname === '/api/v1/events/evt-long-1') {
      await route.fulfill({
        json: {
          event_id: 'evt-long-1',
          payload_id: 'pid-long-1',
          event_time: '2026-11-25T10:15:30.000Z',
          ingest_time: '2026-11-25T10:15:31.000Z',
          ingest_seq: 777,
          endpoint_id: 'ep-long',
          hostname: 'WIN-FINANCE-09',
          user_name: 'alice',
          event_type: 'file',
          event_action: 'file_copied',
          severity: 88,
          process_name: longProcessName,
          file_path: longFilePath,
          status: 'warning',
          summary_preview: longFilePath,
          payload: { full_path: longFilePath },
          features: {},
          risk: {},
          related_events: [],
        },
      });
    } else if (url.pathname === '/api/v1/events/histogram') {
      await route.fulfill({ json: { interval: '1m', start: '', end: '', total_events: emptyMode ? 0 : 1, buckets: [] } });
    } else if (url.pathname === '/api/v1/events/facets') {
      await route.fulfill({ json: { event_types: [], hostnames: [], users: [], statuses: [], processes: [] } });
    } else if (url.pathname === '/api/v1/alerts') {
      await route.fulfill({ json: { items: [], counts: { critical: 0, high: 0, medium: 0, low: 0, open: 0 } } });
    } else if (url.pathname === '/api/v1/endpoints') {
      await route.fulfill({
        json: {
          items: [
            {
              endpoint_id: 'ep-long',
              agent_id: 'ep-long',
              hostname: 'WIN-FINANCE-09',
              user_name: 'alice',
              status: 'online',
              raw_status: 'active',
              risk_level: 'CRITICAL',
              risk_score: 94,
              last_seen_at: new Date().toISOString(),
            },
          ],
          summary: { total: 1, online: 1, offline: 0 },
        },
      });
    } else if (url.pathname === '/api/risk-events') {
      await route.fulfill({
        json: {
          ok: true,
          risk_events: [
            {
              id: 1,
              agent_id: 'ep-long',
              hostname: 'WIN-FINANCE-09',
              username: 'alice',
              risk_score: 94,
              created_at: new Date().toISOString(),
              correlated_signals_json: {
                cert_scenarios: [{ id: 'CERT-EXFIL', description: 'Bulk archive staging' }],
                heuristics: {
                  detections: [
                    {
                      scenario: 'Sensitive File Staging',
                      severity: 'CRITICAL',
                      score: 94,
                      reasons: ['High volume read/write pattern'],
                    },
                  ],
                  domain_scores: { LOGON: 20, FILE: 92, DEVICE: 40, HTTP: 15 },
                },
              },
            },
          ],
        },
      });
    } else if (url.pathname.startsWith('/api/v1/detection/ml/endpoints/')) {
      await route.fulfill({
        json: {
          ok: true,
          agent_id: 'ep-long',
          as_of: '2026-11-25',
          model_state: 'available',
          freshness_days: 0,
          consecutive_complete_days: 24,
          forecast_ready: true,
          review_eligible: true,
          prediction: {
            agent_id: 'ep-long',
            review_date: '2026-11-25',
            threat_probability: 0.91,
            fused_risk: 0.89,
            if_risk: 0.78,
            forecasted_risk: 0.85,
            drift_error: 0.0912,
            predicted_scenario: 'exfiltration',
            selection_status: 'selected',
            observation_complete: true,
          },
        },
      });
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });

  try {
    await page.goto(base);
    await page.getByText('WIN-FINANCE-09', { exact: true }).waitFor();

    // Verify pure white body surface & no desktop horizontal page overflow
    const desktopMetrics = await page.evaluate(() => ({
      bg: getComputedStyle(document.body).backgroundColor,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
    }));
    assert.equal(desktopMetrics.bg, 'rgb(255, 255, 255)');
    assert.ok(desktopMetrics.overflowX <= 1, `Desktop overflowX=${desktopMetrics.overflowX}`);

    // Explicit severity label & keyboard full-value dialog
    await page.getByRole('row').filter({ hasText: 'WIN-FINANCE-09' }).getByText('Critical', { exact: true }).waitFor();
    await page.getByRole('button', { name: 'View full target value for evt-long-1' }).click();
    await page.getByRole('dialog').getByText(longFilePath, { exact: true }).waitFor();
    await page.keyboard.press('Escape');

    // Keyboard Enter opens Event Evidence Drawer with full untruncated path
    const row = page.getByRole('row').filter({ hasText: 'WIN-FINANCE-09' });
    await row.focus();
    await row.press('Enter');
    await page.getByText('Event Evidence Drawer', { exact: true }).waitFor();
    await page.getByRole('dialog').getByText(longFilePath, { exact: false }).first().waitFor();
    await page.keyboard.press('Escape');

    // Empty state distinct message
    emptyMode = true;
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await page.getByText('No events match the selected time range and filters.', { exact: true }).waitFor();

    // Restored SOC Matrix workflow + DrillDownDrawer
    emptyMode = false;
    await page.getByRole('link', { name: 'SOC Matrix', exact: true }).click();
    await page.getByText('Endpoint & User Risk Matrix', { exact: true }).waitFor();
    await page.getByText('Attack Surface & Domain Vectors', { exact: true }).waitFor();
    const matrixRow = page.getByRole('row').filter({ hasText: 'WIN-FINANCE-09' });
    await matrixRow.click();
    await page.getByRole('dialog').getByText('SOC Action Protocol', { exact: true }).waitFor();
    await page.getByRole('dialog').getByText('Sensitive File Staging', { exact: true }).waitFor();
    await page.keyboard.press('Escape');

    // Narrow viewport (390px) check: zero page overflow & working mobile menu
    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(100);
    const mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(mobileOverflow <= 1, `Mobile overflowX=${mobileOverflow}`);

    await page.getByRole('button', { name: 'Open navigation menu' }).click();
    await page.getByRole('navigation', { name: 'Mobile SOC Modules' }).getByRole('link', { name: 'Log Explorer' }).click();
    await page.getByRole('heading', { name: 'Log Explorer' }).waitFor();
    await page.getByRole('button', { name: 'Refresh', exact: true }).click();
    await page.getByTestId('event-table-viewport').getByText('WIN-FINANCE-09', { exact: true }).waitFor();

    const postNavMobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(postNavMobileOverflow <= 1, `Log Explorer mobile overflowX=${postNavMobileOverflow}`);

    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
});
