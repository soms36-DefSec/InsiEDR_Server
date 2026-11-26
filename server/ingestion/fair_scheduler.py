"""Byte-weighted Deficit Round Robin (DRR) and priority-lane fair scheduler."""
from __future__ import annotations

import math
import threading
from collections import defaultdict, deque
from dataclasses import dataclass


@dataclass(frozen=True)
class FairQueueRef:
    seq: int
    endpoint_id: str
    size_bytes: int
    priority: str = "normal"


class DeficitRoundRobin:
    """Per-endpoint byte-weighted DRR scheduler with bounded references and zero busy-spin."""

    def __init__(self, quantum: int = 256 * 1024, max_refs: int = 100_000) -> None:
        self.quantum = max(1024, int(quantum))
        self.max_refs = max(64, int(max_refs))
        self.queues: dict[str, deque[FairQueueRef]] = defaultdict(deque)
        self.deficit: dict[str, int] = defaultdict(int)
        self.active: deque[str] = deque()
        self._enqueued_seqs: set[int] = set()
        self._total_refs = 0

    def __len__(self) -> int:
        return self._total_refs

    def add(self, ref: FairQueueRef) -> bool:
        if ref.seq in self._enqueued_seqs or self._total_refs >= self.max_refs:
            return False
        queue = self.queues[ref.endpoint_id]
        if not queue:
            self.active.append(ref.endpoint_id)
        queue.append(ref)
        self._enqueued_seqs.add(ref.seq)
        self._total_refs += 1
        return True

    def next_record(self) -> FairQueueRef | None:
        """Select the next eligible record across active endpoints without starving small senders."""
        if not self.active:
            return None

        while self.active:
            made_progress = False
            min_rounds_needed: int | None = None

            for _ in range(len(self.active)):
                endpoint = self.active[0]
                queue = self.queues[endpoint]
                if not queue:
                    self.active.popleft()
                    self.deficit.pop(endpoint, None)
                    self.queues.pop(endpoint, None)
                    continue

                self.deficit[endpoint] += self.quantum
                head = queue[0]
                cost = max(1, int(head.size_bytes))
                if cost <= self.deficit[endpoint]:
                    queue.popleft()
                    self.deficit[endpoint] -= cost
                    self._enqueued_seqs.discard(head.seq)
                    self._total_refs -= 1
                    self.active.popleft()
                    if queue:
                        self.active.append(endpoint)
                    else:
                        self.deficit.pop(endpoint, None)
                        self.queues.pop(endpoint, None)
                    return head

                needed = int(math.ceil((cost - self.deficit[endpoint]) / self.quantum))
                min_rounds_needed = needed if min_rounds_needed is None else min(min_rounds_needed, needed)
                self.active.rotate(-1)

            if not self.active:
                return None

            # Fast-forward deficits when every active head exceeds a single quantum so we never spin.
            if not made_progress and min_rounds_needed and min_rounds_needed > 0:
                bonus = min_rounds_needed * self.quantum
                for ep in self.active:
                    self.deficit[ep] += bonus
        return None


class PriorityFairScheduler:
    """Work-conserving priority DRR across critical (20%), normal (70%), and background (10%)."""

    _DEFAULT_SCHEDULE = (
        ("critical", 2),
        ("normal", 7),
        ("background", 1),
    )

    def __init__(self, quantum: int = 256 * 1024, max_refs: int = 100_000) -> None:
        self._lock = threading.Lock()
        self._lanes: dict[str, DeficitRoundRobin] = {
            name: DeficitRoundRobin(quantum=quantum, max_refs=max_refs)
            for name in ("critical", "normal", "background")
        }
        self._cycle: list[str] = []
        for name, slots in self._DEFAULT_SCHEDULE:
            self._cycle.extend([name] * slots)
        self._cursor = 0

    def add(self, seq: int, endpoint_id: str, size_bytes: int, priority: str = "normal") -> bool:
        lane_name = priority if priority in self._lanes else "normal"
        ref = FairQueueRef(seq=seq, endpoint_id=endpoint_id, size_bytes=max(1, int(size_bytes)), priority=lane_name)
        with self._lock:
            return self._lanes[lane_name].add(ref)

    def total_queued(self) -> int:
        with self._lock:
            return sum(len(lane) for lane in self._lanes.values())

    def next_record(self) -> FairQueueRef | None:
        with self._lock:
            n = len(self._cycle)
            for offset in range(n):
                idx = (self._cursor + offset) % n
                lane_name = self._cycle[idx]
                rec = self._lanes[lane_name].next_record()
                if rec is not None:
                    self._cursor = (idx + 1) % n
                    return rec

            # Work-conserving borrow across all lanes if weighted cursor skipped an occupied lane.
            for lane_name in ("critical", "normal", "background"):
                rec = self._lanes[lane_name].next_record()
                if rec is not None:
                    return rec
            return None

    def next_batch(self, *, max_records: int = 256, max_bytes: int = 8 * 1024 * 1024) -> list[FairQueueRef]:
        batch: list[FairQueueRef] = []
        total_bytes = 0
        while len(batch) < max_records:
            rec = self.next_record()
            if rec is None:
                break
            if batch and total_bytes + rec.size_bytes > max_bytes:
                # Re-insert head if adding it would exceed the byte budget.
                with self._lock:
                    self._lanes[rec.priority].add(rec)
                break
            batch.append(rec)
            total_bytes += rec.size_bytes
        return batch
