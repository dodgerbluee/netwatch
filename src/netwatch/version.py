"""The version people see, and where its releases are listed.

The release number arrives as the image's VERSION build argument. A local build
says "dev".
"""

from __future__ import annotations

import os

RELEASES_URL = "https://github.com/dodgerbluee/netwatch/releases"


def resolve(build_argument: str) -> str:
    return build_argument.strip().removeprefix("v") or "dev"


VERSION = resolve(os.environ.get("NETWATCH_VERSION", ""))
