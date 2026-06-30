import json
from collections.abc import Generator
from pathlib import Path

from sqlalchemy import create_engine, text
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import get_settings

DB_CONFIG_FILE = Path(__file__).parent.parent / "db_config.json"


def _load_db_override() -> dict | None:
    if DB_CONFIG_FILE.exists():
        try:
            return json.loads(DB_CONFIG_FILE.read_text())
        except Exception:
            return None
    return None


def build_url_from_parts(cfg: dict) -> str:
    host = cfg.get("host", "localhost")
    port = cfg.get("port", 5432)
    name = cfg.get("name", "sectool")
    user = cfg.get("user", "sectool")
    password = cfg.get("password", "")
    ssl_mode = cfg.get("ssl_mode", "")
    url = f"postgresql+psycopg://{user}:{password}@{host}:{port}/{name}"
    if ssl_mode:
        url += f"?sslmode={ssl_mode}"
    return url


_settings = get_settings()
_db_override = _load_db_override()
_database_url = build_url_from_parts(_db_override) if _db_override else _settings.database_url

_CONNECT_ARGS = {
    "connect_timeout": 5,  # fail fast instead of waiting for OS TCP timeout
    "keepalives": 1,       # enable TCP keepalives (works on Windows; timing controlled by OS)
}

engine = create_engine(
    _database_url,
    pool_pre_ping=True,
    pool_recycle=280,    # recycle connections before 5-min NAT timeout kills them
    pool_size=5,
    max_overflow=10,
    connect_args=_CONNECT_ARGS,
)
SessionLocal = sessionmaker(autocommit=False, autoflush=False, bind=engine)


class Base(DeclarativeBase):
    pass


def get_db() -> Generator[Session, None, None]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()


def get_current_db_config() -> dict:
    override = _load_db_override()
    if override:
        return {**override, "source": "override", "password": ""}
    return {
        "host": "192.168.136.172",
        "port": 5432,
        "name": "sectool",
        "user": "sectool",
        "password": "",
        "ssl_mode": "",
        "source": "default",
    }


def save_db_config(cfg: dict) -> None:
    DB_CONFIG_FILE.write_text(json.dumps(cfg, indent=2))


def reset_db_config() -> None:
    if DB_CONFIG_FILE.exists():
        DB_CONFIG_FILE.unlink()


def test_db_connection(cfg: dict) -> tuple[bool, str]:
    try:
        url = build_url_from_parts(cfg)
        test_engine = create_engine(url, pool_pre_ping=True, connect_args=_CONNECT_ARGS)
        with test_engine.connect() as conn:
            conn.execute(text("SELECT 1"))
        test_engine.dispose()
        return True, "Connection successful"
    except Exception as exc:
        return False, str(exc)
