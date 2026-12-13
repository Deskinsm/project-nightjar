"""Read-only smoke check for the in-process simulator."""

import asyncio

from nightjar.simulation import Simulation


async def main() -> None:
    model = Simulation()
    await model.connect(system_address="memory://nightjar")
    async for state in model.core.connection_state():
        if state.is_connected:
            print("In-process simulator ready. No PX4 connection or mission dispatch.")
            return
    raise SystemExit(1)


if __name__ == "__main__":
    asyncio.run(main())
