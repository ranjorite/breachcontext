"""Lightweight Python wrapper for the Relate embedded graph database (.rl bundle)."""

from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any


_DB_LOCK = threading.Lock()


class RelateError(RuntimeError):
    """Raised when a Relate Cypher execution fails."""


class RelateClient:
    """Executes Cypher queries against a persistent Relate .rl file or directory."""

    def __init__(self, db_path: Path | str, relate_bin: str | None = None) -> None:
        self.db_path = Path(db_path)
        self.relate_bin = relate_bin or self._resolve_relate_bin()

    @staticmethod
    def _resolve_relate_bin() -> str:
        found = shutil.which("relate")
        if found:
            return found
        default_win = Path(
            os.environ.get("LOCALAPPDATA", ""),
            "Programs",
            "relate",
            "relate.exe",
        )
        if default_win.exists():
            return str(default_win)
        raise FileNotFoundError(
            "Could not find 'relate' binary on PATH or in %LOCALAPPDATA%\\Programs\\relate."
        )

    def query(self, cypher: str, params: dict[str, Any] | None = None) -> list[dict[str, Any]]:
        """Run a Cypher query against the Relate store and return rows as list[dict]."""
        statement = self._bind_params(cypher, params) if params else cypher
        cmd = [
            self.relate_bin,
            "--database",
            str(self.db_path),
            "--json",
            "query",
            statement,
        ]
        with _DB_LOCK:
            res = subprocess.run(
                cmd,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
        if res.returncode != 0:
            raise RelateError(
                f"Relate query failed (exit {res.returncode}):\n{res.stderr.strip()}\nCypher: {statement}"
            )
        # Filter out any telemetry notice lines before JSON
        json_line = ""
        for line in res.stdout.splitlines():
            s = line.strip()
            if s.startswith("{"):
                json_line = s
                break
        if not json_line:
            return []
        payload = json.loads(json_line)
        return payload.get("data", [])

    def run_batch(self, statements: list[str]) -> None:
        """Execute multiple Cypher statements via stdin in a single Relate process."""
        joined = ";\n".join(s.strip().rstrip(";") for s in statements if s.strip()) + ";\n"
        cmd = [
            self.relate_bin,
            "--database",
            str(self.db_path),
            "--json",
            "query",
        ]
        with _DB_LOCK:
            res = subprocess.run(
                cmd,
                input=joined,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
        if res.returncode != 0:
            raise RelateError(
                f"Relate batch failed (exit {res.returncode}):\n{res.stderr.strip()}"
            )

    def info(self) -> dict[str, Any]:
        """Return Relate store metadata without opening a query session."""
        cmd = [self.relate_bin, "--json", "info", "--database", str(self.db_path)]
        with _DB_LOCK:
            res = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8")
        if res.returncode != 0:
            raise RelateError(res.stderr.strip())
        for line in res.stdout.splitlines():
            s = line.strip()
            if s.startswith("{"):
                return json.loads(s)
        return {}

    @staticmethod
    def _bind_params(cypher: str, params: dict[str, Any]) -> str:
        """Safely inline JSON-encoded literal parameters for CLI execution."""
        bound = cypher
        for key, val in params.items():
            literal = json.dumps(val, ensure_ascii=False)
            bound = bound.replace(f"${key}", literal)
        return bound
