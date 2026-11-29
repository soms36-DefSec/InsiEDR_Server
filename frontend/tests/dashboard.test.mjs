import { after, before, test } from 'node:test';
import assert from 'node:assert/strict';
import { mkdir, writeFile } from 'node:fs/promises';
import { fileURLToPath } from 'node:url';
import { createServer } from 'vite';
import { chromium } from 'playwright';

const root = fileURLToPath(new URL('../', import.meta.url));
const reports = fileURLToPath(new URL('../../reports/dashboard-audit/', import.meta.url));
let server, browser, base;

const TENANT_ID = '6b92290b-4bb1-5b8d-835b-606fb4e55a40';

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
      tenant_id: TENANT_ID,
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

test('dashboard opens directly on SOC Overview with strictly 2 nav tabs and zero AI/ML labels', async () => {
  const page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const sessionCalls = [];

  await page.routeWebSocket('**/ws/soc*', (route) => {
    route.send(
      JSON.stringify({
        version: 1,
        type: 'heartbeat',
        sequence: 1,
        scope: 'tenant',
        tenant_id: TENANT_ID,
        server_time: new Date().toISOString(),
      }),
    );
  });

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/auth/session') {
      sessionCalls.push(route.request().method());
      await route.fulfill({ status: 404, json: { detail: 'Not Found' } });
    } else if (url.pathname === '/api/v1/system/health') {
      await route.fulfill({ json: makeSystemHealth() });
    } else if (url.pathname === '/api/v1/endpoints') {
      await route.fulfill({ json: { items: [], summary: { total: 500, online: 487, offline: 13 } } });
    } else if (url.pathname === '/api/risk-events') {
      await route.fulfill({ json: { ok: true, risk_events: [] } });
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });

  try {
    await page.goto(base);
    await page.getByRole('heading', { name: 'SOC Overview' }).waitFor();
    assert.ok(page.url().includes('/overview'));

    const navLinks = await page.getByRole('navigation', { name: 'SOC Modules' }).getByRole('link').allTextContents();
    assert.deepEqual(navLinks, ['Log Explorer', 'SOC Overview']);
    assert.equal(await page.getByLabel('Operator API Key').count(), 0);
    assert.deepEqual(sessionCalls, []);

    const bodyText = await page.evaluate(() => document.body.innerText);
    assert.ok(!/Model V3|Model VQ|Isolation Forest|XGBoost|Machine Learning/i.test(bodyText));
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
        tenant_id: TENANT_ID,
        server_time: new Date().toISOString(),
        nonce: 'hb-nonce-1',
      }),
    );
  });

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/v1/events/search') {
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
              user_name: `alice-v${version}`,
              event_type: 'network',
              event_action: 'connect',
              severity: 20,
              process_name: 'pwsh.exe',
              status: 'success',
              summary_preview: `Protocol=TLS, DestPort=443, Version=${version}`,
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
          tenant_id: TENANT_ID,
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
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });

  try {
    await page.goto(`${base}log-explorer`);
    await page.getByText('alice-v1', { exact: true }).waitFor();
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
          tenant_id: TENANT_ID,
          server_time: new Date().toISOString(),
          watermark: `commit-${10 + i}`,
          committed_events: 1,
        }),
      );
    }
    await page.getByText('alice-v2', { exact: true }).waitFor();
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
        tenant_id: TENANT_ID,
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

    await page.getByText('analyst-49999', { exact: true }).waitFor();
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
    await page.getByText('analyst-9', { exact: true }).waitFor();
    await page.getByRole('row').filter({ hasText: 'analyst-9' }).press('Enter');
    assert.equal(await page.evaluate(() => window.selectedRow), 'evt-9');

    await page.evaluate(() => window.breakView());
    await page.getByRole('alert').waitFor();
  } finally {
    await page.close();
  }
});

test('HTTP 429 retry recovers silently with zero error banner, drawer XSS immunity, pivots, and SOC Overview', async () => {
  const page = await browser.newPage({ viewport: { width: 1600, height: 1000 } });
  const errors = [];
  page.on('pageerror', (err) => errors.push(err.message));

  let socket;
  let searchAttempts = 0;
  let searchRequests = [];
  let activeUser = 'alice';

  await page.routeWebSocket('**/ws/soc*', (route) => {
    socket = route;
    route.send(
      JSON.stringify({
        version: 1,
        type: 'heartbeat',
        sequence: 1,
        scope: 'tenant',
        tenant_id: TENANT_ID,
        server_time: new Date().toISOString(),
      }),
    );
  });

  await page.route('**/api/**', async (route) => {
    const url = new URL(route.request().url());
    if (url.pathname === '/api/v1/events/search') {
      searchAttempts += 1;
      // Simulate transient HTTP 429 on first search call (with 1s Retry-After)
      if (searchAttempts === 1) {
        await route.fulfill({
          status: 429,
          headers: { 'Retry-After': '1' },
          json: { ok: false, error: { code: 'QUERY_ADMISSION_THROTTLED', message: 'Query capacity busy' } },
        });
        return;
      }
      const body = route.request().postDataJSON();
      searchRequests.push(body);
      const usr = body?.filters?.user_name || activeUser;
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
              hostname: 'USB-HOST-1',
              user_name: usr,
              event_type: 'usb',
              event_action: 'usb_connected',
              severity: 70,
              process_name: 'explorer.exe',
              file_path: 'E:\\payroll.xlsx',
              usb_device_id: 'A198B',
              status: 'warning',
              summary_preview: 'USB_Class=Storage, Serial=A198B, Status=Mounted',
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
          usb_device_id: 'A198B',
          status: 'warning',
          summary_preview: 'USB_Class=Storage, Serial=A198B, Status=Mounted',
          payload: { malicious: '<script>window.__xss_ran=true</script>', usb_id: 'USB-999' },
          features: { usb_class: 'Storage' },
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
          total_events: 12,
          buckets: [
            { timestamp: '2026-11-25T09:58:00Z', count: 2 },
            { timestamp: '2026-11-25T09:59:00Z', count: 3 },
            { timestamp: '2026-11-25T10:00:00Z', count: 7 },
          ],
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
              raw_status: 'active',
              risk_level: 'CRITICAL',
              risk_score: 94,
              last_seen_at: new Date().toISOString(),
            },
          ],
          summary: { total: 500, online: 487, offline: 13 },
        },
      });
    } else if (url.pathname === '/api/risk-events') {
      await route.fulfill({
        json: {
          ok: true,
          risk_events: [
            {
              id: 1,
              agent_id: 'ep-usb',
              hostname: 'USB-HOST-1',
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
    } else {
      await route.fulfill({ json: { items: [] } });
    }
  });

  try {
    await page.goto(`${base}log-explorer`);
    // During transient 429 retry, zero error alert should render
    assert.equal(await page.getByRole('alert').count(), 0);

    // After 1s retry, event table resolves with Parameter Breakdown & Username
    await page.getByText('USB_Class=Storage, Serial=A198B, Status=Mounted').waitFor({ timeout: 5000 });
    assert.equal(await page.getByRole('alert').count(), 0);
    assert.ok(searchAttempts >= 2);

    // Selecting row opens Event Parameter Inspection drawer without XSS execution
    await page.getByRole('row').filter({ hasText: 'alice' }).first().click();
    await page.getByText('Event Parameter Inspection', { exact: true }).waitFor();
    await page.getByText('<script>window.__xss_ran=true</script>', { exact: false }).waitFor();
    assert.equal(await page.evaluate(() => window.__xss_ran), undefined);

    // Emit incoming telemetry while paused -> Jump to Latest
    activeUser = 'SHOULD-NOT-REPLACE-YET';
    socket.send(
      JSON.stringify({
        version: 1,
        type: 'telemetry.available',
        sequence: 2,
        scope: 'tenant',
        tenant_id: TENANT_ID,
        server_time: new Date().toISOString(),
        watermark: 'commit-105',
        committed_events: 5,
      }),
    );
    await page.getByTestId('jump-to-latest-btn').waitFor();
    assert.equal(await page.getByText('SHOULD-NOT-REPLACE-YET').count(), 0);

    // Filter User pivot scopes next query via URL params and closes drawer
    await Promise.all([
      page.waitForRequest(
        (req) =>
          req.url().includes('/api/v1/events/search') &&
          req.postDataJSON()?.filters?.user_name === 'alice',
      ),
      page.getByRole('button', { name: 'Filter User' }).click(),
    ]);
    await page.waitForFunction(() => window.location.search.includes('user_name=alice'));
    assert.equal(searchRequests.at(-1).filters.user_name, 'alice');

    // Navigate to SOC Overview (renamed from SOC Matrix)
    await page.getByRole('link', { name: 'SOC Overview', exact: true }).click();
    await page.getByRole('heading', { name: 'SOC Overview' }).waitFor();
    await page.getByText('Endpoint & User Risk Overview', { exact: true }).waitFor();
    await page.getByText('Attack Surface & Domain Vectors', { exact: true }).waitFor();
    await page.getByText('Online Fleet Ratio', { exact: true }).waitFor();
    await page.getByText('Mean Threat Score', { exact: true }).waitFor();
    await page.getByText('Top Risk Entities', { exact: true }).waitFor();

    // Open behavioral drill-down drawer and verify zero ML/V3 labels
    const overviewRow = page.getByRole('row').filter({ hasText: 'USB-HOST-1' });
    await overviewRow.click();
    await page.getByRole('dialog').getByText('SOC Action Protocol', { exact: true }).waitFor();
    await page.getByRole('dialog').getByText('Sensitive File Staging', { exact: true }).waitFor();
    const drawerText = await page.getByRole('dialog').innerText();
    assert.ok(!/Model V3|Isolation Forest|RVFL|Forecasted/i.test(drawerText));
    await page.keyboard.press('Escape');

    // Verify white body background & zero overflow on desktop + mobile (390px)
    const desktopMetrics = await page.evaluate(() => ({
      bg: getComputedStyle(document.body).backgroundColor,
      overflowX: document.documentElement.scrollWidth - window.innerWidth,
    }));
    assert.equal(desktopMetrics.bg, 'rgb(255, 255, 255)');
    assert.ok(desktopMetrics.overflowX <= 1, `Desktop overflowX=${desktopMetrics.overflowX}`);

    await page.setViewportSize({ width: 390, height: 844 });
    await page.waitForTimeout(100);
    const mobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(mobileOverflow <= 1, `Mobile overflowX=${mobileOverflow}`);

    await page.getByRole('button', { name: 'Open navigation menu' }).click();
    await page.getByRole('navigation', { name: 'Mobile SOC Modules' }).getByRole('link', { name: 'Log Explorer' }).click();
    await page.getByRole('heading', { name: 'Log Explorer' }).waitFor();

    const postNavMobileOverflow = await page.evaluate(
      () => document.documentElement.scrollWidth - window.innerWidth,
    );
    assert.ok(postNavMobileOverflow <= 1, `Log Explorer mobile overflowX=${postNavMobileOverflow}`);

    assert.deepEqual(errors, []);
  } finally {
    await page.close();
  }
});
