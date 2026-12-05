"""Operator commands for the collector lab (explicit, label-scoped, never project-wide).

    python -m tests.lab.labctl snapshot   # record every NON-lab container/network/volume
    python -m tests.lab.labctl verify     # compare with the recorded snapshot; exit 1 if different
    python -m tests.lab.labctl leftovers  # list anything named soccollab-* (labeled or not)
    python -m tests.lab.labctl down       # remove lab containers/networks/volumes by label
    python -m tests.lab.labctl rmi        # remove the lab images (keeps pulled base images)

Nothing here touches a resource that is not named ``soccollab-*`` AND carrying the lab label.
"""

import argparse
import json
import sys
from pathlib import Path

from tests.lab.labkit.dockerctl import Docker, diff_snapshots
from tests.lab.labkit.env import Lab

REPO = Path(__file__).resolve().parents[3]
STATE = Path(__file__).resolve().parent / ".state"
SNAPSHOT = STATE / "foreign-snapshot.json"


def make_lab(work: Path) -> Lab:
    return Lab(Docker(allowed_bind_sources=[work]), REPO, work)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="labctl")
    parser.add_argument("command", choices=["snapshot", "verify", "leftovers", "down", "rmi"])
    args = parser.parse_args(argv)
    STATE.mkdir(exist_ok=True)
    docker = Docker(allowed_bind_sources=[STATE])
    lab = Lab(docker, REPO, STATE)
    if args.command == "snapshot":
        SNAPSHOT.write_text(json.dumps(docker.snapshot_foreign(), indent=1, sort_keys=True))
        print(f"recorded {SNAPSHOT.name}")
    elif args.command == "verify":
        if not SNAPSHOT.exists():
            print("no snapshot recorded", file=sys.stderr)
            return 2
        changes = diff_snapshots(json.loads(SNAPSHOT.read_text()), docker.snapshot_foreign())
        print("\n".join(changes) if changes else "non-lab resources: unchanged")
        return 1 if changes else 0
    elif args.command == "leftovers":
        found = docker.lab_named_anything()
        print(json.dumps(found, indent=1))
        return 1 if any(found.values()) else 0
    elif args.command == "down":
        print(json.dumps(lab.down(), indent=1))
    elif args.command == "rmi":
        print(json.dumps(lab.remove_lab_images()))
    return 0


if __name__ == "__main__":
    sys.exit(main())
