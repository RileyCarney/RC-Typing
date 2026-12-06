"""Anti-cheat and keystroke plausibility heuristics."""

from __future__ import annotations

from bisect import bisect_left
import math
from typing import List, Tuple
from rctyping_common.models import KeystrokeEvent


def evaluate_keystroke_integrity(
    events: List[KeystrokeEvent],
    server_duration_ms: int,
    min_human_iki_ms: float = 0.0,
    min_iki_stddev_ms: float = 4.0,
    max_clock_skew_ms: int = 4000,
    target_length: int = 0,
    reconstructed_length: int = 0,
) -> Tuple[str, List[str]]:
    """Analyze keystroke event dynamics for automation, macros, or manipulation.

    Returns:
        (integrity_status, list_of_flags)
        integrity_status is either 'clean' or 'flagged'.
    """
    flags: List[str] = []
    keydown_events = [e for e in events if e.type == "keydown"]

    if not keydown_events:
        return "flagged", ["no_events"]

    if len(keydown_events) < 10:
        flags.append("insufficient_events")

    if target_length > 0 and reconstructed_length < int(target_length * 0.8):
        flags.append("incomplete_passage")

    # 1. Untrusted browser events (synthetic script dispatch)
    if any(not e.is_trusted for e in events):
        flags.append("untrusted_browser_event")

    # 2. Timing bounds and clock skew
    first_t = min(e.t_ms for e in keydown_events)
    last_t = max(e.t_ms for e in keydown_events)
    client_duration = last_t - first_t
    skew = abs(client_duration - server_duration_ms)
    if skew > max_clock_skew_ms:
        flags.append(f"clock_skew_excessive_{skew}ms")

    # 3. Inter-keystroke intervals (IKIs) and monotonic timestamp check
    ikis: List[float] = []
    non_monotonic = False
    for i in range(1, len(keydown_events)):
        delta = keydown_events[i].t_ms - keydown_events[i - 1].t_ms
        if delta < 0:
            non_monotonic = True
        else:
            ikis.append(float(delta))
    if non_monotonic:
        flags.append("non_monotonic_timestamps")

    if ikis:
        mean_iki = sum(ikis) / len(ikis)
        variance = sum((x - mean_iki) ** 2 for x in ikis) / len(ikis)
        stddev_iki = math.sqrt(variance)

        # Optional minimum IKI speed check (disabled when min_human_iki_ms <= 0)
        if min_human_iki_ms > 0 and mean_iki < min_human_iki_ms:
            flags.append(f"inhuman_speed_iki_{mean_iki:.1f}ms")

        # Suspiciously uniform timing (macro loop without realistic human jitter).
        # Scale threshold proportionally at very high speeds so >600 WPM / limitless typing
        # with natural relative jitter is not falsely flagged.
        effective_min_stddev = min(min_iki_stddev_ms, mean_iki * 0.08)
        if len(ikis) >= 20 and effective_min_stddev > 0 and stddev_iki < effective_min_stddev:
            flags.append(f"uniform_timing_loop_stddev_{stddev_iki:.2f}ms")

    # 4. Key Dwell Times (keydown to keyup)
    dwells: List[float] = []
    keyup_dict: dict[str, list[int]] = {}
    for e in events:
        if e.type == "keyup":
            keyup_dict.setdefault(e.key, []).append(e.t_ms)
    for ku_list in keyup_dict.values():
        ku_list.sort()

    keyup_cursors: dict[str, int] = {}
    for kd in keydown_events:
        ku_list = keyup_dict.get(kd.key)
        if ku_list:
            start = keyup_cursors.get(kd.key, 0)
            idx = bisect_left(ku_list, kd.t_ms, lo=start)
            if idx < len(ku_list):
                dwells.append(float(ku_list[idx] - kd.t_ms))
                keyup_cursors[kd.key] = idx + 1

    if len(dwells) >= 20:
        # Check if all dwell times are identical and non-zero (macro device with fixed duration)
        unique_dwells = set(round(d, 1) for d in dwells)
        if len(unique_dwells) == 1 and next(iter(unique_dwells)) > 0:
            flags.append("uniform_dwell_fixed_macro")

    integrity = "clean" if not flags else "flagged"
    return integrity, flags
