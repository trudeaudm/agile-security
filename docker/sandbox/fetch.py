"""Download pinned toolchain binaries from their official GitHub releases (build time only)."""

import io
import os
import sys
import tarfile
import urllib.error
import urllib.request


def get(url: str) -> bytes:
    with urllib.request.urlopen(url, timeout=120) as r:
        return r.read()


def foundry(version: str, dest: str) -> None:
    url = (
        "https://github.com/foundry-rs/foundry/releases/download/"
        f"{version}/foundry_{version}_linux_amd64.tar.gz"
    )
    with tarfile.open(fileobj=io.BytesIO(get(url)), mode="r:gz") as tar:
        for name in ("forge", "cast", "anvil"):
            member = tar.getmember(name)
            with open(os.path.join(dest, name), "wb") as f:
                f.write(tar.extractfile(member).read())
            os.chmod(os.path.join(dest, name), 0o755)


def solc(versions: str, dest: str) -> None:
    for v in versions.split():
        url = f"https://github.com/ethereum/solidity/releases/download/v{v}/solc-static-linux"
        try:
            data = get(url)
        except urllib.error.HTTPError as e:
            # A version list can run ahead of the releases; skip what does not exist.
            print(f"skip solc {v}: {e.code}", file=sys.stderr)
            continue
        os.makedirs(os.path.join(dest, v), exist_ok=True)
        path = os.path.join(dest, v, f"solc-{v}")
        with open(path, "wb") as f:
            f.write(data)
        os.chmod(path, 0o755)
        print(f"solc {v}")


if __name__ == "__main__":
    kind, arg, dest = sys.argv[1:4]
    {"foundry": foundry, "solc": solc}[kind](arg, dest)
