"""Download the pinned tools while the image is built, checking each digest.

    python fetch.py tools /out/bin
    python fetch.py solc /out/.svm
"""

from __future__ import annotations

import hashlib
import io
import json
import sys
import tarfile
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HERE = Path(__file__).resolve().parent
SOLC = "https://binaries.soliditylang.org/linux-amd64/"


def download(url: str, sha256: str) -> bytes:
    # binaries.soliditylang.org answers 403 to urllib's own name.
    request = urllib.request.Request(url, headers={"User-Agent": "curl/8"})
    with urllib.request.urlopen(request, timeout=300) as r:
        data: bytes = r.read()
    if (got := hashlib.sha256(data).hexdigest()) != sha256:
        sys.exit(f"error: {url} has digest {got}, not {sha256}")
    return data


def place(path: Path, data: bytes) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)
    path.chmod(0o755)


def tools(out: Path) -> None:
    for tool in json.loads((HERE / "tools.json").read_text()):
        wanted = set(tool["binaries"])
        with tarfile.open(fileobj=io.BytesIO(download(tool["url"], tool["sha256"]))) as archive:
            for member in archive:
                name = Path(member.name).name
                if member.isfile() and name in wanted and (f := archive.extractfile(member)):
                    place(out / name, f.read())
                    wanted.discard(name)
        if wanted:
            sys.exit(f"error: {tool['url']} holds no {', '.join(sorted(wanted))}")


def solc(out: Path) -> None:
    def one(item: tuple[str, str]) -> None:
        version, (sha256, name) = item[0], item[1].split()
        place(out / version / f"solc-{version}", download(SOLC + name, sha256))
    with ThreadPoolExecutor(8) as pool:
        list(pool.map(one, json.loads((HERE / "solc.json").read_text()).items()))


if __name__ == "__main__":
    {"tools": tools, "solc": solc}[sys.argv[1]](Path(sys.argv[2]))
