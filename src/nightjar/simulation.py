"""Deterministic in-process MAVSDK interface model. No network or SDK access."""

from __future__ import annotations

from types import SimpleNamespace

from nightjar.home import snapshot_from_telemetry


def simulation_home():
    """Fixed synthetic telemetry, independent of the proposal and approval."""
    return snapshot_from_telemetry(
        latitude_deg=47.3977419, longitude_deg=8.5455938, absolute_altitude_m=488.0
    )


class Simulation:
    """State transitions are synchronous. Acknowledgements can be delayed independently."""

    def __init__(self):
        self.core = self.telemetry = self.action = self
        self.phase = "ground"
        self.altitude = 0.0

    async def connect(self, *, system_address: str):
        if system_address != "memory://nightjar":
            raise ValueError("In-process simulation only")

    async def connection_state(self):
        yield SimpleNamespace(is_connected=True)

    async def health(self):
        yield SimpleNamespace(is_home_position_ok=True, is_global_position_ok=True)

    async def home(self):
        yield simulation_home()

    async def position(self):
        yield SimpleNamespace(relative_altitude_m=self.altitude if self.phase == "air" else 0)

    async def armed(self):
        yield self.phase in ("armed", "air")

    async def in_air(self):
        yield self.phase == "air"

    async def set_takeoff_altitude(self, altitude_m):
        self.altitude = altitude_m

    async def acknowledge_arm(self):
        if self.phase != "armed":
            raise RuntimeError("Simulation did not arm")

    async def acknowledge_takeoff(self):
        if self.phase != "air":
            raise RuntimeError("Simulation did not take off")

    async def disarm(self):
        if self.phase == "air":
            raise RuntimeError("Cannot disarm in air")
        self.phase = "ground"

    async def land(self):
        self.phase = "ground"
