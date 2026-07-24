"""One-time fetch of the official MITRE ATT&CK Enterprise STIX bundle into
data/attack/ (gitignored — ~50MB, too large to commit). If this fetch never
runs or fails, mitre.py degrades to "unavailable" rather than crashing; it
does not assume this file exists.
"""

import sys
from pathlib import Path

import httpx

URL = "https://raw.githubusercontent.com/mitre-attack/attack-stix-data/master/enterprise-attack/enterprise-attack.json"
DEST = Path(__file__).resolve().parent.parent / "data" / "attack" / "enterprise-attack.json"


def main():
    DEST.parent.mkdir(parents=True, exist_ok=True)
    print(f"Fetching {URL} ...")
    try:
        with httpx.stream("GET", URL, timeout=60, follow_redirects=True) as response:
            response.raise_for_status()
            with open(DEST, "wb") as f:
                f.writelines(response.iter_bytes())
    except httpx.HTTPError as exc:
        print(f"Fetch failed: {exc}. mitre.py will degrade to 'unavailable' until this succeeds.", file=sys.stderr)
        sys.exit(1)

    print(f"Saved {DEST} ({DEST.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
