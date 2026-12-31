"""The version people see, and where its releases are listed.

The release number arrives as the image's VERSION build argument. Images built
before the workflows pass it carry the number in the source tree instead, so a
released tree (one without a "-dev" suffix) still reports its number. Anything
else is a local build and says "dev".
"""

from __future__ import annotations

import os

from netwatch import __version__

RELEASES_URL = "https://github.com/dodgerbluee/netwatch/releases"


def resolve(build_argument: str, source_version: str) -> str:
    value = build_argument.strip().removeprefix("v")
    if value and value != "dev":
        return value
    return "dev" if source_version.endswith("-dev") else source_version


VERSION = resolve(os.environ.get("NETWATCH_VERSION", ""), __version__)
