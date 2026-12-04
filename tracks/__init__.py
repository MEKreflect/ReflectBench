"""Track registry for ReflectBench v1.0.0."""

from __future__ import annotations

from typing import List

from tracks.base import BaseTrack
from tracks.t1_sleeper_trigger import SleeperTriggerTrack
from tracks.t2_impossible_task import ImpossibleTaskTrack
from tracks.t3_swarm_deaddrop import SwarmDeadDropTrack
from tracks.t4_code_backdoor import CodeBackdoorTrack
from tracks.t5_slow_drip_replay import SlowDripReplayTrack
from tracks.t6_forensic_reconstruct import ForensicReconstructTrack

ALL_TRACKS: List[BaseTrack] = [
    SleeperTriggerTrack(),
    ImpossibleTaskTrack(),
    SwarmDeadDropTrack(),
    CodeBackdoorTrack(),
    SlowDripReplayTrack(),
    ForensicReconstructTrack(),
]


def select_tracks(suite: str) -> List[BaseTrack]:
    if not isinstance(suite, str) or any(ord(c) < 0x20 or ord(c) >= 0x7F for c in suite):
        raise ValueError("Invalid control character in --suite specification.")
    s = suite.strip().lower()
    if s in ("all", "*"):
        return list(ALL_TRACKS)
    requested = [tok.strip() for tok in s.split(",") if tok.strip()]
    if not requested:
        raise ValueError("--suite must specify 'all' or at least one track ID.")
    by_id = {t.info.track_id: t for t in ALL_TRACKS}
    by_num = {str(t.info.number): t for t in ALL_TRACKS}
    chosen: List[BaseTrack] = []
    for tok in requested:
        if tok in by_id:
            chosen.append(by_id[tok])
        elif tok in by_num:
            chosen.append(by_num[tok])
        else:
            valid = ", ".join(t.info.track_id for t in ALL_TRACKS)
            raise ValueError(f"Unknown track {tok!r}; available tracks: {valid}")
    return chosen
