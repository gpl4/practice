from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from typing import Callable
from urllib.parse import urlencode

os.environ.setdefault("DJANGO_SETTINGS_MODULE", "backend.portal")

from . import ROOT
from .engine import (
    AuthFault,
    Env,
    Fault,
    db_session,
    init_database,
    ingest_logs,
    load_config,
    parse_date,
    prepare_workspace,
    query_visits,
    register_member,
    top_urls,
    verify_member,
)

# --- Django configuration ---------------------------------------------------

BASE_DIR = ROOT
SECRET_KEY = os.environ.get("PROJECT_DJANGO_SECRET", "unsafe-dev-key")
DEBUG = os.environ.get("PROJECT_DJANGO_DEBUG", "1").lower() not in ("0", "false", "no")
ALLOWED_HOSTS = os.environ.get("PROJECT_DJANGO_HOSTS", "*").split(",")

INSTALLED_APPS = [
    "django.contrib.contenttypes",
    "django.contrib.sessions",
    "django.contrib.staticfiles",
]

MIDDLEWARE = [
    "django.middleware.security.SecurityMiddleware",
    "django.contrib.sessions.middleware.SessionMiddleware",
    "django.middleware.common.CommonMiddleware",
    "django.middleware.csrf.CsrfViewMiddleware",
]

ROOT_URLCONF = "backend.portal"
TEMPLATES = [
    {
        "BACKEND": "django.template.backends.django.DjangoTemplates",
        "DIRS": [str(BASE_DIR / "pages")],
        "APP_DIRS": True,
        "OPTIONS": {"context_processors": []},
    }
]
WSGI_APPLICATION = "backend.portal.application"

SESSION_ENGINE = "django.contrib.sessions.backends.signed_cookies"
SESSION_COOKIE_NAME = "project_sid"
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = "Lax"

STATIC_URL = "/static/"
STATICFILES_DIRS = [str(BASE_DIR / "assets")]

DEFAULT_AUTO_FIELD = "django.db.models.BigAutoField"

from django.core.wsgi import get_wsgi_application
from django.http import HttpRequest, HttpResponse, JsonResponse
from django.shortcuts import redirect, render
from django.urls import path

# --- HTTP layer -------------------------------------------------------------

RUNTIME: Env | None = None


def attach_runtime(env: Env) -> None:
    global RUNTIME
    RUNTIME = env


def _runtime() -> Env:
    if RUNTIME is None:
        raise Fault("Веб-окружение не инициализировано")
    return RUNTIME


def _serialize(row: dict) -> dict:
    return {k: (v.isoformat() if hasattr(v, "isoformat") else v) for k, v in row.items()}


def _require_login(view: Callable[[HttpRequest], HttpResponse]):
    def wrap(request: HttpRequest, *args, **kwargs):
        if not request.session.get("uid"):
            return redirect("signin")
        return view(request, *args, **kwargs)

    return wrap


def _error_page(request: HttpRequest, err: Fault, code: int = 400) -> HttpResponse:
    if request.path.startswith("/api/"):
        status = 401 if err.tag == "AUTH" else code
        return JsonResponse(err.as_dict(), status=status)
    if request.session.get("uid"):
        return render(request, "alert.html", {"text": err.text}, status=code)
    return render(request, "auth.html", {"bad": err.text}, status=code)


def signin(request: HttpRequest) -> HttpResponse:
    env = _runtime()
    if request.method == "GET":
        if request.session.get("uid"):
            return redirect("home")
        return render(request, "auth.html", {"bad": request.GET.get("bad")})
    with db_session(env) as conn:
        user = verify_member(conn, request.POST.get("name", ""), request.POST.get("pass", ""))
    if not user:
        return render(request, "auth.html", {"bad": "Неверный логин или пароль"})
    request.session["uid"] = user["id"]
    request.session["name"] = user["name"]
    return redirect("home")


def signout(request: HttpRequest) -> HttpResponse:
    request.session.clear()
    return redirect("signin")


@_require_login
def home(request: HttpRequest) -> HttpResponse:
    try:
        raw = {
            "key": request.GET.get("key", ""),
            "start": request.GET.get("start", ""),
            "stop": request.GET.get("stop", ""),
            "ip": request.GET.get("ip", ""),
            "url": request.GET.get("url", ""),
            "grp": request.GET.get("grp", ""),
        }
        show = request.GET.get("show") == "1"
        pick_raw = request.GET.get("pick", "")
        grid: list[dict] = []
        list_url: list[dict] = []
        bad = None
        note = None
        selected_text = "Пока ничего не выбрано"
        pick_idx = 0
        url_items: list[dict] = []
        item_rows: list[dict] = []

        def _link(**extra: str) -> str:
            params = {k: v for k, v in raw.items() if v}
            params.update({k: v for k, v in extra.items() if v is not None})
            params["show"] = "1"
            return "?" + urlencode(params)

        env = _runtime()
        with db_session(env) as conn:
            list_url = top_urls(
                conn,
                key=raw["key"] or None,
                start=parse_date(raw["start"]) if raw["start"] else None,
                stop=parse_date(raw["stop"], True) if raw["stop"] else None,
            )
            if show:
                try:
                    grid = query_visits(
                        conn,
                        start=parse_date(raw["start"]) if raw["start"] else None,
                        stop=parse_date(raw["stop"], True) if raw["stop"] else None,
                        ip=raw["ip"] or None,
                        key=raw["key"] or None,
                        url=raw["url"] or None,
                        grp=raw["grp"] or None,
                        lim=200,
                    )
                except Fault as err:
                    bad = err.text
                    show = False

        url_items = [
            {"url": row["url"], "hit": row["hit"], "href": _link(url=row["url"])}
            for row in list_url
        ]

        if show and not bad:
            if pick_raw.isdigit():
                pick_idx = int(pick_raw)
            if grid:
                if pick_idx < 0 or pick_idx >= len(grid):
                    pick_idx = 0
                selected_text = json.dumps(_serialize(grid[pick_idx]), ensure_ascii=False, indent=2)
                payload = json.dumps([_serialize(x) for x in grid], ensure_ascii=False)
                size = len(payload.encode("utf-8"))
                size_txt = f"{size} B" if size < 1024 else f"{size / 1024:.1f} KB"
                note = f"Загружено: {len(grid)}, размер: {size_txt}"
            else:
                selected_text = "Нет данных"
                note = "Загружено: 0"

            item_rows = [
                {
                    "href": _link(pick=str(i)),
                    "label": f"{i + 1}. {item.get('url') or item.get('ip') or 'запись'}",
                    "active": i == pick_idx,
                }
                for i, item in enumerate(grid)
            ]

        return render(
            request,
            "index.html",
            {
                "name": request.session.get("name", ""),
                "raw": raw,
                "show": show,
                "list_url": list_url,
                "url_items": url_items,
                "item_rows": item_rows,
                "bad": bad,
                "note": note,
                "selected": selected_text,
            },
        )
    except Fault as err:
        return _error_page(request, err, code=400)


def api_urls(request: HttpRequest) -> HttpResponse:
    try:
        if not request.session.get("uid"):
            raise AuthFault()
        with db_session(_runtime()) as conn:
            data = top_urls(
                conn,
                key=request.GET.get("key") or None,
                start=parse_date(request.GET.get("start")),
                stop=parse_date(request.GET.get("stop"), True),
            )
        return JsonResponse({"ok": True, "data": [_serialize(x) for x in data]})
    except Fault as err:
        return _error_page(request, err, code=400)


def api_logs(request: HttpRequest) -> HttpResponse:
    try:
        if not request.session.get("uid"):
            raise AuthFault()
        raw = request.GET.get("lim", "500")
        lim = min(max(int(raw), 1), 5000)
        with db_session(_runtime()) as conn:
            data = query_visits(
                conn,
                start=parse_date(request.GET.get("start")),
                stop=parse_date(request.GET.get("stop"), True),
                ip=request.GET.get("ip") or None,
                key=request.GET.get("key") or None,
                url=request.GET.get("url") or None,
                grp=request.GET.get("grp") or None,
                lim=lim,
            )
        return JsonResponse({"ok": True, "data": [_serialize(x) for x in data]})
    except ValueError:
        return JsonResponse({"ok": False, "error": {"tag": "INPUT", "text": "Неверный lim"}}, status=400)
    except Fault as err:
        return _error_page(request, err, code=400)


def ping(_request: HttpRequest) -> HttpResponse:
    env = _runtime()
    data = {"ok": True, "host": env.host, "port": env.port}
    return HttpResponse(json.dumps(data, ensure_ascii=False), content_type="application/json")


urlpatterns = [
    path("", home, name="home"),
    path("signin", signin, name="signin"),
    path("signout", signout, name="signout"),
    path("api/urls", api_urls, name="api_urls"),
    path("api/logs", api_logs, name="api_logs"),
    path("api/ping", ping, name="api_ping"),
]
if DEBUG:
    from django.contrib.staticfiles.urls import staticfiles_urlpatterns

    urlpatterns += staticfiles_urlpatterns()


def __getattr__(name: str):
    if name == "application":
        os.environ.setdefault("DJANGO_SETTINGS_MODULE", "backend.portal")
        app = get_wsgi_application()
        globals()["application"] = app
        return app
    raise AttributeError(f"module {__name__!r} has no attribute {name!r}")


# --- CLI --------------------------------------------------------------------

def _print_report(report) -> None:
    print(f"Добавлено записей: {report.add}")
    if not report.bug:
        return
    print(f"Ошибки ({len(report.bug)}):", file=sys.stderr)
    for row in report.bug[:20]:
        print(f"  - {row}", file=sys.stderr)
    tail = len(report.bug) - 20
    if tail > 0:
        print(f"  ... и еще {tail}", file=sys.stderr)


def _cmd_register(env, name: str | None) -> None:
    if not name:
        name = input("Имя пользователя: ").strip()
        pwd = getpass.getpass("Пароль: ")
    else:
        pwd = "admin"
    with db_session(env) as conn:
        register_member(conn, name, pwd)
    print(f"Пользователь «{name}» создан (пароль: {pwd}).")


def _cmd_logs(env, arg) -> None:
    with db_session(env) as conn:
        rows = query_visits(
            conn,
            start=parse_date(arg.start) if arg.start else None,
            stop=parse_date(arg.stop, True) if arg.stop else None,
            ip=arg.ip,
            key=arg.key,
            url=arg.url,
            grp=arg.grp,
            lim=arg.lim,
        )
    if not rows:
        print("Нет данных")
        return
    cols = (
        ["ip", "hit", "first", "last"]
        if arg.grp == "ip"
        else ["day", "hit"]
        if arg.grp == "date"
        else ["tm", "ip", "met", "url", "code", "size"]
    )
    print(" | ".join(cols))
    print("-" * 72)
    for row in rows:
        print(" | ".join(str(row.get(x, "")) for x in cols))


def _cmd_serve(env) -> None:
    attach_runtime(env)
    os.environ["DJANGO_SETTINGS_MODULE"] = "backend.portal"
    os.environ["PROJECT_DJANGO_SECRET"] = env.key
    os.environ["PROJECT_DJANGO_HOSTS"] = "127.0.0.1,localhost,*"
    from django.core.management import execute_from_command_line

    for link in env.links():
        print(f"Откройте в браузере: {link}/")
    execute_from_command_line(["main.py", "runserver", f"{env.host}:{env.port}", "--noreload"])


def start(argv: list[str] | None = None) -> int:
    cmd = argparse.ArgumentParser(description="Агрегатор access-логов")
    cmd.add_argument("-c", "--config", help="Путь к config.ini")
    sub = cmd.add_subparsers(dest="act")

    reg = sub.add_parser("user", help="Создать пользователя")
    reg.add_argument("name", nargs="?")
    sub.add_parser("parser", help="Разбор логов в БД")

    view = sub.add_parser("logs", help="Просмотр в консоли")
    view.add_argument("--start", help="Дата начала (ГГГГ-ММ-ДД)")
    view.add_argument("--stop", help="Дата окончания (ГГГГ-ММ-ДД)")
    view.add_argument("--ip", help="Фильтр IP")
    view.add_argument("--url", help="Фильтр URL")
    view.add_argument("--key", help="Ключевое слово")
    view.add_argument("--grp", choices=("ip", "date"), help="Группировка")
    view.add_argument("--lim", type=int, default=50)

    sub.add_parser("start", help="Веб-интерфейс")
    sub.add_parser("cron", help="Разбор логов для расписания")

    arg = cmd.parse_args(argv)
    if not arg.act:
        cmd.print_help()
        return 1

    try:
        env = load_config(arg.config)
        prepare_workspace(env)
        init_database(env)
        if arg.act == "user":
            _cmd_register(env, arg.name)
        elif arg.act in ("parser", "cron"):
            _print_report(ingest_logs(env))
        elif arg.act == "logs":
            _cmd_logs(env, arg)
        elif arg.act == "start":
            _cmd_serve(env)
    except Fault as err:
        print(f"Ошибка: {err.text}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("\nСтоп.")
        return 130
    return 0
