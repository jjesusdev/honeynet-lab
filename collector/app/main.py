import hashlib
import json
import os
import time
import threading
from pathlib import Path

from fastapi import FastAPI
from fastapi.responses import FileResponse

from .db import (
    init_db,
    insert_event,
    fetch_recent,
    fetch_stats,
    count_recent_failures,
    create_alert,
    fetch_alerts,
)
from .geoip import lookup

LOG_PATH = Path(os.getenv("COWRIE_JSON_LOG", "/data/cowrie/log/cowrie/cowrie.json"))
POLL_SECONDS = 2

# Detector simple de fuerza bruta (MVP)
BRUTE_FORCE_WINDOW_MINUTES = int(os.getenv("BRUTE_FORCE_WINDOW_MINUTES", "10"))
BRUTE_FORCE_THRESHOLD = int(os.getenv("BRUTE_FORCE_THRESHOLD", "5"))

app = FastAPI(title="Honeynet Lab API", version="0.1.0")


def normalize_event(raw: dict) -> dict:
    src_ip = raw.get("src_ip")
    geo = lookup(src_ip)
    return {
        "event_id": raw.get("eventid") or raw.get("session") or None,
        "ts": raw.get("timestamp"),
        "src_ip": src_ip,
        "src_port": raw.get("src_port"),
        "dst_port": raw.get("dst_port"),
        "username": raw.get("username"),
        "password": raw.get("password"),
        "event_type": raw.get("eventid"),
        "message": raw.get("message"),
        "sensor": raw.get("sensor"),
        "geo_country": geo.get("geo_country"),
        "geo_city": geo.get("geo_city"),
        "geo_lat": geo.get("geo_lat"),
        "geo_lon": geo.get("geo_lon"),
        "raw": json.dumps(raw),
    }


def make_event_id(raw: dict, line_no: int) -> str:
    # Cowrie no siempre trae un id único por evento; generamos uno estable.
    base = "|".join(
        [
            str(raw.get("session", "")),
            str(raw.get("timestamp", "")),
            str(raw.get("eventid", "")),
            str(raw.get("src_ip", "")),
            str(raw.get("src_port", "")),
            str(raw.get("message", "")),
            str(line_no),
        ]
    )
    return hashlib.sha256(base.encode("utf-8")).hexdigest()[:24]


def maybe_detect_bruteforce(event: dict) -> None:
    """Regla MVP: muchas fallas de login desde la misma IP en una ventana corta."""
    if event.get("event_type") != "cowrie.login.failed":
        return
    src_ip = event.get("src_ip")
    if not src_ip:
        return
    failures = count_recent_failures(src_ip, BRUTE_FORCE_WINDOW_MINUTES)
    if failures < BRUTE_FORCE_THRESHOLD:
        return
    severity = "high" if failures >= BRUTE_FORCE_THRESHOLD * 3 else "medium"
    evidence = {
        "src_ip": src_ip,
        "failures": failures,
        "window_minutes": BRUTE_FORCE_WINDOW_MINUTES,
        "threshold": BRUTE_FORCE_THRESHOLD,
        "last_seen": event.get("ts"),
    }
    created = create_alert("ssh_bruteforce", src_ip, severity, evidence)
    if created:
        print(f"[alert] fuerza bruta detectada desde {src_ip} ({failures} fallas)")


def tail_log():
    """Lee el log JSON de Cowrie de forma continua (tipo tail -f)."""
    # Esperar a que exista el archivo
    while not LOG_PATH.exists():
        print(f"[collector] Esperando log en {LOG_PATH} ...")
        time.sleep(POLL_SECONDS)

    print(f"[collector] Leyendo log: {LOG_PATH}")
    with LOG_PATH.open("r", encoding="utf-8", errors="ignore") as f:
        # Ir al final para no re-procesar histórico en cada reinicio del MVP
        f.seek(0, os.SEEK_END)
        line_no = 0
        while True:
            line = f.readline()
            if not line:
                time.sleep(POLL_SECONDS)
                continue
            line_no += 1
            line = line.strip()
            if not line:
                continue
            try:
                raw = json.loads(line)
            except json.JSONDecodeError:
                continue
            event = normalize_event(raw)
            # Asegurar un id único estable para idempotencia
            event["event_id"] = make_event_id(raw, line_no)
            try:
                inserted = insert_event(event)
                if inserted:
                    print(f"[collector] evento {event['event_type']} desde {event['src_ip']}")
                    maybe_detect_bruteforce(event)
            except Exception as e:
                print(f"[collector] error insertando evento: {e}")


@app.on_event("startup")
def on_startup():
    # Reintento simple por si Postgres tarda en aceptar conexiones
    for attempt in range(30):
        try:
            init_db()
            break
        except Exception as e:
            print(f"[collector] DB no lista (intento {attempt + 1}/30): {e}")
            time.sleep(2)
    else:
        raise RuntimeError("No se pudo inicializar la base de datos")

    t = threading.Thread(target=tail_log, daemon=True)
    t.start()
    print("[collector] API lista")


@app.get("/api/health")
def health():
    return {"status": "ok"}


@app.get("/api/events")
def events(limit: int = 100):
    return {"items": fetch_recent(limit=min(limit, 500))}


@app.get("/api/stats")
def stats():
    return fetch_stats()


@app.get("/api/alerts")
def alerts(limit: int = 50):
    return {"items": fetch_alerts(limit=min(limit, 200))}


# Dashboard estático (servido en / sin pisar las rutas /api/*)
DASHBOARD_DIR = Path(__file__).resolve().parent.parent / "dashboard"
INDEX_HTML = DASHBOARD_DIR / "index.html"


@app.get("/")
def dashboard():
    if INDEX_HTML.exists():
        return FileResponse(str(INDEX_HTML))
    return {"message": "Dashboard no encontrado. Revisa el montaje de ./dashboard."}
