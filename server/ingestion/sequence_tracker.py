"""Per-endpoint epoch and sequence gap tracking across priority classes."""
from __future__ import annotations

import threading
from collections import OrderedDict
from dataclasses import dataclass, field


@dataclass
class _EndpointSeqState:
    agent_epoch: str
    max_seq: int = -1
    seen_window: set[int] = field(default_factory=set)
    gap_count: int = 0


class EndpointSequenceTracker:
    """Tracks sequence ranges across critical and normal priority batches.

    Non-contiguous batches are expected when an endpoint emits separate priority
    streams; only ranges that expire past `window_size` or regress within the
    same epoch count as confirmed gaps.
    """

    def __init__(self, *, window_size: int = 4096, max_endpoints: int = 10_000) -> None:
        self.window_size = max(64, int(window_size))
        self.max_endpoints = max(64, int(max_endpoints))
        self._states: OrderedDict[str, _EndpointSeqState] = OrderedDict()
        self._lock = threading.Lock()
        self.total_gaps_detected = 0

    def observe(self, endpoint_id: str, agent_epoch: str, sequence_start: int, sequence_end: int) -> int:
        """Record an accepted batch range and return newly detected missing sequence count."""
        if sequence_end < sequence_start:
            return 0
        with self._lock:
            state = self._states.get(endpoint_id)
            if state is None or state.agent_epoch != agent_epoch:
                state = _EndpointSeqState(agent_epoch=agent_epoch)
                self._states[endpoint_id] = state
                while len(self._states) > self.max_endpoints:
                    self._states.popitem(last=False)
            else:
                self._states.move_to_end(endpoint_id)

            new_gaps = 0
            old_max = state.max_seq
            if sequence_end > old_max:
                new_floor = max(0, sequence_end - self.window_size + 1)
                if old_max >= 0 and new_floor > 0:
                    prev_floor = max(0, old_max - self.window_size + 1)
                    for expired in range(prev_floor, min(new_floor, old_max + 1)):
                        if expired in state.seen_window:
                            state.seen_window.discard(expired)
                        else:
                            new_gaps += 1
                state.max_seq = sequence_end

            window_floor = max(0, state.max_seq - self.window_size + 1)
            for seq in range(max(sequence_start, window_floor), sequence_end + 1):
                state.seen_window.add(seq)

            if new_gaps > 0:
                state.gap_count += new_gaps
                self.total_gaps_detected += new_gaps
            return new_gaps

    def snapshot(self, endpoint_id: str) -> dict[str, int | str] | None:
        with self._lock:
            state = self._states.get(endpoint_id)
            if state is None:
                return None
            return {
                "agent_epoch": state.agent_epoch,
                "max_seq": state.max_seq,
                "gap_count": state.gap_count,
            }
