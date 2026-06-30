"""
Startup checker for optional external CLI tools and Python packages.
Called once in the FastAPI lifespan; results cached for the /api/qualys/tool-status endpoint.
"""
import logging
import shutil
import subprocess

logger = logging.getLogger(__name__)

# {name: (available, version_string)}
_cache: dict[str, tuple[bool, str | None]] = {}

_CLI_TOOLS = [
    ("nmap",   "Qualys network scanner — /api/qualys/network-scans/{id}/run"),
    ("nuclei", "Qualys DAST scanner   — /api/qualys/dast-scans/{id}/run"),
    ("trivy",  "Qualys container scan  — /api/qualys/container-scans/{id}/run"),
]


def _probe_cli(name: str) -> tuple[bool, str | None]:
    if not shutil.which(name):
        return False, None
    try:
        result = subprocess.run(
            [name, "--version"],
            capture_output=True, text=True, timeout=5,
        )
        first_line = (result.stdout or result.stderr).strip().splitlines()[0]
        return True, first_line
    except Exception:
        return True, "installed"


def _probe_yara() -> tuple[bool, str | None]:
    try:
        import yara  # type: ignore[import]
        version = getattr(yara, "__version__", "installed")
        return True, version
    except ImportError:
        return False, None


def check_tools() -> list[dict]:
    """Probe all optional tools; log results; populate cache. Returns status list."""
    results: list[dict] = []
    logger.info("Optional tool check:")

    for name, description in _CLI_TOOLS:
        available, version = _probe_cli(name)
        _cache[name] = (available, version)
        if available:
            logger.info("  ✓  %-10s %s  (%s)", name, description, version)
        else:
            logger.warning("  !  %-10s NOT FOUND — %s will use simulated data", name, description)
        results.append({"tool": name, "available": available, "version": version, "used_by": description})

    # yara-python (Python package, not CLI)
    available, version = _probe_yara()
    _cache["yara-python"] = (available, version)
    if available:
        logger.info("  ✓  yara-python (%s) — CrowdStrike YARA rule scanning active", version)
    else:
        logger.warning("  !  yara-python NOT INSTALLED — YARA scanning uses string/regex fallback")
    results.append({
        "tool": "yara-python",
        "available": available,
        "version": version,
        "used_by": "CrowdStrike YARA rule engine — /api/cs/yara/scan",
    })

    return results


def get_tool_status() -> list[dict]:
    """Return cached tool status (populated at startup)."""
    return [
        {"tool": name, "available": available, "version": version}
        for name, (available, version) in _cache.items()
    ]
