from __future__ import annotations

import argparse
import json
from pathlib import Path

from deadbus.store import DynamoDBStateStore, default_feeders

STATE_PATH = Path(__file__).resolve().parent / ".deployment_state.json"


def seed_plant(region: str, feeders_table: str, audit_table: str, reset: bool = False) -> None:
    store = DynamoDBStateStore(
        feeders_table=feeders_table,
        audit_table=audit_table,
        region_name=region,
    )
    for feeder in default_feeders():
        existing = store.get_feeder(feeder.equipment_id)
        if existing is None or reset:
            store.put_feeder_initial(feeder)
            print(f"[seed] Put {feeder.equipment_id} ({feeder.state.value})")
        else:
            print(f"[seed] Kept existing {feeder.equipment_id} ({existing.state.value})")


def main() -> None:
    parser = argparse.ArgumentParser(description="Seed or reset Substation plant feeders in DynamoDB")
    parser.add_argument("--reset", action="store_true", help="Overwrite existing feeder records")
    args = parser.parse_args()
    state = json.loads(STATE_PATH.read_text(encoding="utf-8"))
    seed_plant(state["region"], state["feeders_table"], state["audit_table"], reset=args.reset)


if __name__ == "__main__":
    main()
