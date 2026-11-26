"""Send encrypted synthetic telemetry to an explicitly selected TEST deployment.

Does not delete data, restart services, or infer production credentials. Use a
separate database and the same resource limits/storage class as the target host.
"""
from __future__ import annotations

import argparse
import asyncio
import base64
import copy
import json
import os
import random
import sys
import time
import uuid
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path

import httpx
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from server.crypto.aesgcm_plugin import AES_GCM_AAD
from shared.crypto_utils import normalize_aes_key
from shared.protocol import encrypted_payload_headers


def build_envelope(agent_id, template, key):
    now = datetime.now(timezone.utc).isoformat().replace('+00:00', 'Z')
    payload = copy.deepcopy(template)
    payload.update(schema='insiedr.agent.telemetry.v1', protocol_version='2.0',
                   payload_id=str(uuid.uuid4()), agent_id=agent_id, hostname=agent_id,
                   collected_at=now, username='loadtest')
    for collector in payload['collectors']:
        collector.update(collected_at=now, hostname=agent_id)
    nonce = os.urandom(12)
    cipher = AESGCM(key).encrypt(nonce, json.dumps(payload).encode(), AES_GCM_AAD)
    envelope = {'protocol_version': '2.0', 'scheme': 'aes-256-gcm',
                'payload_id': payload['payload_id'], 'key_id': 'loadtest',
                'nonce': base64.b64encode(nonce).decode(),
                'ciphertext': base64.b64encode(cipher).decode(), 'created_at': now}
    return envelope, encrypted_payload_headers(envelope, agent_id, payload['payload_id'])


async def run(args):
    key = normalize_aes_key(os.environ['INSIEDR_LOADTEST_AES_KEY'])
    token = os.environ['INSIEDR_LOADTEST_AGENT_TOKEN']
    template = json.loads(Path(args.template).read_text()) if args.template else {
        'collectors': [{'collector': name, 'status': 'success', 'payload': {'count': 1}}
                       for name in ('process', 'network', 'dns', 'file', 'usb', 'logon',
                                    'registry', 'driver', 'lsass', 'wmi', 'usn', 'memory',
                                    'clipboard', 'http', 'persistence', 'decoy')]}
    if not isinstance(template.get('collectors'), list) or not template['collectors']:
        raise ValueError('Template must contain collector observations')
    counts, latency = Counter(), []
    acknowledgements_by_agent = Counter()
    quiet_latencies = []
    noisy_latencies = []
    deadline = time.monotonic() + args.duration
    prefix = getattr(args, 'agent_prefix', None) or ('loadtest-' + uuid.uuid4().hex[:8])
    limits = httpx.Limits(max_connections=args.concurrency, max_keepalive_connections=args.concurrency)
    admission = asyncio.Semaphore(args.concurrency)

    async with httpx.AsyncClient(timeout=30, limits=limits) as client:
        async def agent(index):
            noisy = index == 0 and args.noisy_interval is not None
            interval = args.noisy_interval if noisy else args.interval
            if not args.burst:
                await asyncio.sleep(random.uniform(0, min(interval, args.duration)))
            while time.monotonic() < deadline:
                envelope, headers = build_envelope(f'{prefix}-{index}', template, key)
                headers['Authorization'] = f'Bearer {token}'
                # Retries send identical bytes and identity, matching agent replay.
                for attempt in range(6):
                    started = time.monotonic()
                    try:
                        async with admission:
                            response = await client.post(args.url, json=envelope, headers=headers)
                        counts[str(response.status_code)] += 1
                        if response.status_code == 202:
                            body = response.json()
                            if (body.get('payload_id') == envelope['payload_id']
                                    and body.get('ok') is True and body.get('status') == 'accepted'):
                                counts['acknowledged'] += 1
                                acknowledgements_by_agent[index] += 1
                            else:
                                counts['invalid_ack'] += 1
                            break
                        if response.status_code not in (429, 500, 502, 503, 504):
                            counts['rejected'] += 1
                            break
                    except (httpx.HTTPError, ValueError):
                        counts['request_error'] += 1
                    finally:
                        elapsed_ms = (time.monotonic() - started) * 1000
                        latency.append(elapsed_ms)
                        if args.noisy_interval is not None:
                            (noisy_latencies if noisy else quiet_latencies).append(elapsed_ms)
                    if attempt == 5 or time.monotonic() >= deadline:
                        counts['unacknowledged'] += 1
                        break
                    await asyncio.sleep(min(10, 2 ** attempt) * random.uniform(.8, 1.2))
                remaining = deadline - time.monotonic()
                if remaining > 0:
                    await asyncio.sleep(min(interval, remaining))
        started = time.monotonic()
        await asyncio.gather(*(agent(i) for i in range(args.agents)))
    elapsed = time.monotonic() - started
    def percentile(samples, fraction):
        return round(samples[min(len(samples) - 1, int(len(samples) * fraction))], 2) if samples else None
    latency.sort()
    collector_observations_per_payload = len(template['collectors'])
    report = {'agent_prefix': prefix, 'agents': args.agents, 'elapsed_seconds': round(elapsed, 2),
              'attempts': len(latency), 'counts': dict(counts),
              'acknowledged_per_second': round(counts['acknowledged'] / elapsed, 2),
              'collector_observations_per_payload': collector_observations_per_payload,
              'estimated_collector_observations_per_second': round(
                  counts['acknowledged'] * collector_observations_per_payload / elapsed, 2),
              'attempt_latency_ms': {'p50': percentile(latency, .5), 'p95': percentile(latency, .95), 'p99': percentile(latency, .99)},
              'note': 'Synthetic client results; verify outbox drain, disk growth and database row counts separately.'}
    report['agents_acknowledged'] = len(acknowledgements_by_agent)
    if args.noisy_interval is not None:
        report['noisy_agent'] = {
            'agent_id': f'{prefix}-0', 'interval_seconds': args.noisy_interval,
            'acknowledged': acknowledgements_by_agent[0],
            'attempt_p95_ms': percentile(sorted(noisy_latencies), .95),
            'other_agents_attempt_p95_ms': percentile(sorted(quiet_latencies), .95),
        }
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)
    Path(args.output).write_text(json.dumps(report, indent=2))
    print(json.dumps(report, indent=2))
    return 1 if len(acknowledgements_by_agent) != args.agents or any(counts[k] for k in ('unacknowledged', 'invalid_ack', 'rejected')) else 0


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--url', required=True, help='Explicit test /api/logs URL')
    parser.add_argument('--agents', type=int, default=200)
    parser.add_argument('--duration', type=float, default=300)
    parser.add_argument('--interval', type=float, default=10)
    parser.add_argument('--concurrency', type=int, default=32)
    parser.add_argument('--noisy-interval', type=float, help='Send from agent zero at this interval while others keep their normal interval')
    parser.add_argument('--burst', action='store_true', help='Start all agents together')
    parser.add_argument('--agent-prefix', help='Explicit agent ID prefix (defaults to random loadtest-<id>)')
    parser.add_argument('--template', help='Sanitized representative telemetry JSON')
    parser.add_argument('--output', default='capacity-results.json')
    args = parser.parse_args()
    if min(args.agents, args.duration, args.interval, args.concurrency) <= 0:
        parser.error('Load parameters must be positive')
    if args.noisy_interval is not None and not 0 < args.noisy_interval < args.interval:
        parser.error('--noisy-interval must be positive and shorter than --interval')
    sys.exit(asyncio.run(run(args)))
