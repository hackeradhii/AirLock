import json
import os
from pathlib import Path
from secrets import token_urlsafe


def create(directory: str, name: str, value: str) -> None:
    path = Path(directory) / name
    try:
        with path.open("x", encoding="utf-8") as file:
            file.write(value)
            file.flush()
            os.fsync(file.fileno())
    except FileExistsError:
        pass
    if not path.read_text(encoding="utf-8").strip():
        raise RuntimeError(f"Empty generated credential file: {name}")


if __name__ == "__main__":
    os.umask(0o077)
    create("/gateway-secrets", "runtime", json.dumps({"demo": token_urlsafe(32)}))
    create("/benchmark-secrets", "runtime", json.dumps({f"bench-{i}": token_urlsafe(32) for i in range(100)}))
    create("/gateway-secrets", "operator", token_urlsafe(32))
    create("/gateway-secrets", "audit_keys", json.dumps({"v1": token_urlsafe(32)}))
    create("/tool-secret", "token", token_urlsafe(32))
