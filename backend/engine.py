from __future__ import annotations

import configparser
import contextlib
import fnmatch
import hashlib
import os
import re
import secrets
from dataclasses import dataclass, field
from datetime import datetime, time, timezone
from pathlib import Path
from typing import Any, Generator, Iterable

import pymysql
from pymysql import err as mysql_err
from pymysql.cursors import DictCursor

from . import ROOT


class Fault(Exception):
    def __init__(self, text: str, tag: str = "FAULT") -> None:
        self.text = text
        self.tag = tag
        super().__init__(text)

    def as_dict(self) -> dict:
        return {"ok": False, "error": {"tag": self.tag, "text": self.text}}


class AuthFault(Fault):
    def __init__(self, text: str = "Требуется вход") -> None:
        super().__init__(text, "AUTH")


class DataFault(Fault):
    def __init__(self, text: str) -> None:
        super().__init__(text, "DATA")


class InputFault(Fault):
    def __init__(self, text: str) -> None:
        super().__init__(text, "INPUT")


def _seed_ini() -> str:
    key = secrets.token_hex(32)
    return f"""[db]
host = 127.0.0.1
port = 3306
name = project
user = root
pass =
charset = utf8mb4

[web]
host = 127.0.0.1
port = 8080
key = {key}

[logs]
dir = data
mask = access*.log
chunk = 65536
"""


def _ensure_ini() -> Path:
    path = ROOT / "config.ini"
    if not path.exists():
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(_seed_ini(), encoding="utf-8")
    return path


class Env:
    def __init__(self, path: Path, cfg: configparser.ConfigParser) -> None:
        _ = path
        self.dbhost = cfg.get("db", "host", fallback="127.0.0.1").strip()
        self.dbport = cfg.getint("db", "port", fallback=3306)
        self.dbname = cfg.get("db", "name", fallback="project").strip()
        self.dbuser = cfg.get("db", "user", fallback="root").strip()
        self.dbpass = cfg.get("db", "pass", fallback="").strip()
        self.charset = cfg.get("db", "charset", fallback="utf8mb4").strip()
        self.wait = cfg.getint("db", "timeout", fallback=5)

        self.host = cfg.get("web", "host", fallback="127.0.0.1").strip()
        self.port = cfg.getint("web", "port", fallback=8080)
        self.key = cfg.get("web", "key", fallback="change-me").strip()

        raw = cfg.get("logs", "dir", fallback="data").strip()
        self.logdir = (ROOT / raw).resolve()
        self.mask = cfg.get("logs", "mask", fallback="access*.log").strip()
        self.chunk = cfg.getint("logs", "chunk", fallback=65536)

    def connect(self, *, with_db: bool = True) -> pymysql.connections.Connection:
        kwargs = {
            "host": self.dbhost,
            "port": self.dbport,
            "user": self.dbuser,
            "password": self.dbpass,
            "charset": self.charset,
            "cursorclass": DictCursor,
            "connect_timeout": self.wait,
            "autocommit": False,
        }
        if with_db:
            kwargs["database"] = self.dbname
        return pymysql.connect(**kwargs)

    def links(self) -> list[str]:
        host = "127.0.0.1" if self.host in ("", "0.0.0.0") else self.host
        if self.port == 80:
            return [f"http://{host}"]
        return [f"http://{host}:{self.port}"]


def load_config(path: str | None = None) -> Env:
    cfg = configparser.ConfigParser()
    if path:
        ini = Path(path).resolve()
        if not ini.is_file():
            raise InputFault(f"Файл настроек не найден: {ini}")
    else:
        ini = _ensure_ini()
    cfg.read(ini, encoding="utf-8")
    return Env(ini, cfg)


def prepare_workspace(env: Env) -> None:
    os.makedirs(env.logdir, exist_ok=True)
    items = list(env.logdir.iterdir()) if env.logdir.is_dir() else []
    seen = any(x.is_file() and fnmatch.fnmatch(x.name, env.mask) for x in items)
    if seen:
        return
    (env.logdir / "access.log").write_text(
        "\n".join(
            [
                '127.0.0.1 - - [10/Oct/2024:13:55:36 -0700] "GET /apache_pb.gif HTTP/1.0" 200 2326',
                '192.168.1.10 - frank [10/Oct/2024:13:55:37 -0700] "GET /index.html HTTP/1.0" 200 5120',
                '192.168.1.10 - frank [10/Oct/2024:13:56:01 -0700] "GET /api/users HTTP/1.1" 200 891',
                '10.0.0.5 - - [11/Oct/2024:09:12:00 -0700] "POST /login HTTP/1.1" 401 128',
                '10.0.0.5 - - [11/Oct/2024:09:12:05 -0700] "POST /login HTTP/1.1" 200 64',
            ]
        )
        + "\n",
        encoding="utf-8",
    )


def parse_date(text: str | None, stop: bool = False):
    if not text:
        return None
    try:
        val = datetime.strptime(text.strip(), "%Y-%m-%d")
    except ValueError as err:
        raise InputFault(f"Неверный формат даты: {text}") from err
    if stop:
        val = datetime.combine(val.date(), time(23, 59, 59))
    return val


def _to_mysql_dt(val: datetime) -> datetime:
    if val.tzinfo is not None:
        return val.astimezone(timezone.utc).replace(tzinfo=None)
    return val


DDL = """
CREATE TABLE IF NOT EXISTS member (
    id INT AUTO_INCREMENT PRIMARY KEY,
    name VARCHAR(64) NOT NULL,
    hash VARCHAR(128) NOT NULL,
    salt VARCHAR(64) NOT NULL,
    born DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_member_name (name)
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;

CREATE TABLE IF NOT EXISTS visit (
    id BIGINT AUTO_INCREMENT PRIMARY KEY,
    ip VARCHAR(45) NOT NULL,
    ident VARCHAR(255) NOT NULL DEFAULT '-',
    who VARCHAR(255) NOT NULL DEFAULT '-',
    tm DATETIME NOT NULL,
    req TEXT NOT NULL,
    met VARCHAR(16),
    url TEXT,
    qry TEXT,
    proto VARCHAR(32),
    code INT,
    size BIGINT,
    ref TEXT,
    ua TEXT,
    src VARCHAR(1024),
    sig VARCHAR(64) NOT NULL,
    born DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE KEY uq_visit_sig (sig),
    KEY idx_visit_ip (ip),
    KEY idx_visit_tm (tm),
    KEY idx_visit_url (url(191))
) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4;
"""


def init_database(env: Env) -> None:
    safe_name = env.dbname.replace("`", "")
    if not safe_name.replace("_", "").isalnum():
        raise DataFault(f"Недопустимое имя базы: {env.dbname}")
    try:
        conn = env.connect(with_db=False)
    except mysql_err.OperationalError as err:
        raise DataFault(f"Не удалось подключиться к MySQL/MariaDB: {err}") from err
    try:
        with conn.cursor() as cur:
            cur.execute(
                f"CREATE DATABASE IF NOT EXISTS `{safe_name}` "
                f"CHARACTER SET {env.charset} COLLATE {env.charset}_unicode_ci"
            )
        conn.commit()
    except mysql_err.MySQLError as err:
        raise DataFault(f"Не удалось создать базу: {err}") from err
    finally:
        conn.close()

    with db_session(env) as conn:
        with conn.cursor() as cur:
            for stmt in (x.strip() for x in DDL.split(";") if x.strip()):
                cur.execute(stmt)


@contextlib.contextmanager
def db_session(env: Env):
    try:
        conn = env.connect()
    except mysql_err.OperationalError as err:
        raise DataFault(f"Не удалось подключиться к БД {env.dbname}: {err}") from err
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def _fetch_one(conn, sql_text: str, args: tuple = ()) -> dict | None:
    with conn.cursor() as cur:
        cur.execute(sql_text, args)
        return cur.fetchone()


def _fetch_all(conn, sql_text: str, args: tuple = ()) -> list[dict]:
    with conn.cursor() as cur:
        cur.execute(sql_text, args)
        return list(cur.fetchall())


def _exec(conn, sql_text: str, args: tuple = ()) -> int:
    with conn.cursor() as cur:
        cur.execute(sql_text, args)
        return cur.rowcount


def _pwd_hash(raw: str, salt: str) -> str:
    return hashlib.pbkdf2_hmac("sha256", raw.encode("utf-8"), salt.encode("utf-8"), 120_000).hex()


def register_member(conn, name: str, pwd: str) -> None:
    name = name.strip()
    if len(name) < 3:
        raise InputFault("Имя пользователя: минимум 3 символа")
    if len(pwd) < 5:
        raise InputFault("Пароль: минимум 5 символов")
    if _fetch_one(conn, "SELECT id FROM member WHERE name = %s", (name,)):
        raise InputFault(f"Пользователь «{name}» уже существует")
    salt = secrets.token_hex(16)
    val = _pwd_hash(pwd, salt)
    _exec(conn, "INSERT INTO member (name, hash, salt) VALUES (%s, %s, %s)", (name, val, salt))


def verify_member(conn, name: str, pwd: str) -> dict | None:
    row = _fetch_one(conn, "SELECT id, name, hash, salt FROM member WHERE name = %s", (name.strip(),))
    if not row:
        return None
    val = _pwd_hash(pwd, row["salt"])
    if secrets.compare_digest(val, row["hash"]):
        return {"id": row["id"], "name": row["name"]}
    return None


def store_visits(conn, rows: Iterable[dict]) -> int:
    sql_text = """
    INSERT IGNORE INTO visit (ip, ident, who, tm, req, met, url, qry, proto, code, size, ref, ua, src, sig)
    VALUES (%(ip)s, %(ident)s, %(who)s, %(tm)s, %(req)s, %(met)s, %(url)s, %(qry)s, %(proto)s,
            %(code)s, %(size)s, %(ref)s, %(ua)s, %(src)s, %(sig)s)
    """
    val = 0
    with conn.cursor() as cur:
        for row in rows:
            payload = dict(row)
            payload["tm"] = _to_mysql_dt(payload["tm"])
            cur.execute(sql_text, payload)
            val += cur.rowcount
    return val


def query_visits(
    conn,
    start: datetime | None = None,
    stop: datetime | None = None,
    ip: str | None = None,
    key: str | None = None,
    url: str | None = None,
    grp: str | None = None,
    lim: int = 200,
) -> list[dict]:
    cond = ["1=1"]
    args: list[Any] = []
    if start:
        cond.append("tm >= %s")
        args.append(start)
    if stop:
        cond.append("tm <= %s")
        args.append(stop)
    if ip:
        cond.append("ip = %s")
        args.append(ip)
    if key:
        like = f"%{key}%"
        cond.append("(LOWER(url) LIKE LOWER(%s) OR LOWER(req) LIKE LOWER(%s) OR LOWER(ref) LIKE LOWER(%s) OR LOWER(ua) LIKE LOWER(%s))")
        args.extend([like, like, like, like])
    if url:
        cond.append("url = %s")
        args.append(url)
    where = " AND ".join(cond)
    args.append(lim)
    if grp == "ip":
        sql_text = f"""
            SELECT ip, CAST(COUNT(*) AS SIGNED) AS hit, MIN(tm) AS first, MAX(tm) AS last
            FROM visit WHERE {where}
            GROUP BY ip ORDER BY hit DESC LIMIT %s
        """
    elif grp == "date":
        sql_text = f"""
            SELECT DATE(tm) AS day, CAST(COUNT(*) AS SIGNED) AS hit
            FROM visit WHERE {where}
            GROUP BY DATE(tm) ORDER BY day DESC LIMIT %s
        """
    else:
        sql_text = f"""
            SELECT tm, ip, met, url, code, size, req, ref, ua, src
            FROM visit WHERE {where}
            ORDER BY tm DESC LIMIT %s
        """
    return _fetch_all(conn, sql_text, tuple(args))


def top_urls(conn, key: str | None = None, start: datetime | None = None, stop: datetime | None = None) -> list[dict]:
    cond = ["url IS NOT NULL"]
    args: list[Any] = []
    if start:
        cond.append("tm >= %s")
        args.append(start)
    if stop:
        cond.append("tm <= %s")
        args.append(stop)
    if key:
        cond.append("LOWER(url) LIKE LOWER(%s)")
        args.append(f"%{key}%")
    sql_text = f"""
        SELECT url, CAST(COUNT(*) AS SIGNED) AS hit
        FROM visit
        WHERE {" AND ".join(cond)}
        GROUP BY url ORDER BY hit DESC LIMIT 200
    """
    return _fetch_all(conn, sql_text, tuple(args))


_LOG_RE = re.compile(
    r'^(\S+)\s+(\S+)\s+(\S+)\s+\[([^\]]+)\]\s+"([^"]*)"\s+(\d+)\s+(\S+)'
    r'(?:\s+"([^"]*)"\s+"([^"]*)")?\s*$'
)
_LOG_TIME = "%d/%b/%Y:%H:%M:%S %z"


@dataclass
class ParseChunk:
    bug: list[str]


@dataclass
class ParseReport:
    add: int = 0
    bug: list[str] = field(default_factory=list)


def _split_request(req: str) -> tuple[str | None, str | None, str | None, str | None]:
    part = req.split()
    if len(part) < 2:
        return None, None, None, req
    met = part[0]
    raw = part[1]
    proto = part[2] if len(part) > 2 else None
    url = raw
    qry = None
    if "?" in raw:
        url, qry = raw.split("?", 1)
    return met, url, qry, proto


def _parse_log_time(raw: str) -> datetime:
    try:
        return datetime.strptime(raw, _LOG_TIME)
    except ValueError as err:
        raise InputFault(f"Неверный формат времени в логе: [{raw}]") from err


def _parse_log_line(line: str, src: str) -> dict | None:
    row = line.strip()
    if not row or row.startswith("#"):
        return None
    mat = _LOG_RE.match(row)
    if not mat:
        raise InputFault(f"Строка не соответствует Apache combined: {row[:100]}...")
    ip, ident, who, tmraw, req, codraw, sizeraw, ref, ua = mat.groups()
    met, url, qry, proto = _split_request(req)
    size = None if sizeraw == "-" else int(sizeraw)
    sig = hashlib.sha256(f"{src}|{row}".encode()).hexdigest()
    return {
        "ip": ip,
        "ident": ident or "-",
        "who": who or "-",
        "tm": _parse_log_time(tmraw),
        "req": req,
        "met": met,
        "url": url,
        "qry": qry,
        "proto": proto,
        "code": int(codraw),
        "size": size,
        "ref": None if ref in (None, "-") else ref,
        "ua": None if ua in (None, "-") else ua,
        "src": src,
        "sig": sig,
    }


def _read_log_batches(path: Path, chunk: int = 65536, batch: int = 500) -> Generator[tuple[list[dict], ParseChunk], None, None]:
    if not path.is_file():
        raise InputFault(f"Файл не найден: {path}")
    bug: list[str] = []
    out: list[dict] = []
    buf = ""
    idx = 0
    with path.open("r", encoding="utf-8", errors="replace") as fh:
        while True:
            raw = fh.read(chunk)
            if not raw:
                break
            buf += raw
            while "\n" in buf:
                row, buf = buf.split("\n", 1)
                idx += 1
                try:
                    item = _parse_log_line(row, str(path))
                except InputFault as err:
                    bug.append(f"Строка {idx}: {err.text}")
                    continue
                if item:
                    out.append(item)
                if len(out) >= batch:
                    yield out, ParseChunk(bug.copy())
                    out = []
        if buf.strip():
            idx += 1
            try:
                item = _parse_log_line(buf, str(path))
            except InputFault as err:
                bug.append(f"Строка {idx}: {err.text}")
            else:
                if item:
                    out.append(item)
    if out:
        yield out, ParseChunk(bug)
    elif idx == 0:
        yield [], ParseChunk(bug)


def _log_files(env: Env) -> list[Path]:
    if not env.logdir.is_dir():
        raise InputFault(f"Каталог логов не найден: {env.logdir}")
    return [x for x in sorted(env.logdir.iterdir()) if x.is_file() and fnmatch.fnmatch(x.name, env.mask)]


def ingest_logs(env: Env) -> ParseReport:
    src = _log_files(env)
    if not src:
        raise InputFault(f"Нет файлов «{env.mask}» в {env.logdir}")
    report = ParseReport()
    with db_session(env) as conn:
        for path in src:
            for pack, stat in _read_log_batches(path, chunk=env.chunk):
                report.bug.extend(stat.bug)
                if pack:
                    report.add += store_visits(conn, pack)
    return report
