import json
import os
import psycopg
from psycopg.rows import dict_row

DB_CONFIG = {
    "host": os.getenv("DB_HOST", "postgres"),
    "port": int(os.getenv("DB_PORT", "5432")),
    "dbname": os.getenv("DB_NAME", "honeynet"),
    "user": os.getenv("DB_USER", "honeynet"),
    "password": os.getenv("DB_PASSWORD", "cambia_esto"),
}


def get_conn():
    return psycopg.connect(**DB_CONFIG, row_factory=dict_row)


def init_db():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                CREATE TABLE IF NOT EXISTS events (
                    id BIGSERIAL PRIMARY KEY,
                    event_id TEXT UNIQUE,
                    ts TIMESTAMPTZ,
                    src_ip TEXT,
                    src_port INTEGER,
                    dst_port INTEGER,
                    username TEXT,
                    password TEXT,
                    event_type TEXT,
                    message TEXT,
                    sensor TEXT,
                    geo_country TEXT,
                    geo_city TEXT,
                    geo_lat DOUBLE PRECISION,
                    geo_lon DOUBLE PRECISION,
                    raw JSONB
                );
                CREATE INDEX IF NOT EXISTS idx_events_ts ON events (ts DESC);
                CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events (src_ip);
                CREATE INDEX IF NOT EXISTS idx_events_type ON events (event_type);

                CREATE TABLE IF NOT EXISTS alerts (
                    id BIGSERIAL PRIMARY KEY,
                    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
                    alert_type TEXT NOT NULL,
                    src_ip TEXT NOT NULL,
                    severity TEXT NOT NULL,
                    evidence JSONB,
                    UNIQUE (alert_type, src_ip, severity)
                );
                CREATE INDEX IF NOT EXISTS idx_alerts_created ON alerts (created_at DESC);
                """
            )
        conn.commit()


def insert_event(event: dict) -> bool:
    """Inserta un evento. Devuelve True si se insertó, False si era duplicado."""
    sql = """
        INSERT INTO events (
            event_id, ts, src_ip, src_port, dst_port, username, password,
            event_type, message, sensor, geo_country, geo_city, geo_lat, geo_lon, raw
        ) VALUES (
            %(event_id)s, %(ts)s, %(src_ip)s, %(src_port)s, %(dst_port)s,
            %(username)s, %(password)s, %(event_type)s, %(message)s, %(sensor)s,
            %(geo_country)s, %(geo_city)s, %(geo_lat)s, %(geo_lon)s, %(raw)s
        )
        ON CONFLICT (event_id) DO NOTHING
        RETURNING id;
    """
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(sql, event)
            row = cur.fetchone()
        conn.commit()
    return row is not None


def fetch_recent(limit: int = 100):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, ts, src_ip, src_port, username, password, event_type,
                       message, geo_country, geo_city, geo_lat, geo_lon
                FROM events
                ORDER BY ts DESC NULLS LAST
                LIMIT %s
                """,
                (limit,),
            )
            return cur.fetchall()


def fetch_stats():
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT COUNT(*) AS total FROM events")
            total = cur.fetchone()["total"]
            cur.execute(
                """
                SELECT src_ip, COUNT(*) AS hits
                FROM events
                WHERE src_ip IS NOT NULL
                GROUP BY src_ip
                ORDER BY hits DESC
                LIMIT 10
                """
            )
            top_ips = cur.fetchall()
            cur.execute(
                """
                SELECT username, password, COUNT(*) AS hits
                FROM events
                WHERE username IS NOT NULL OR password IS NOT NULL
                GROUP BY username, password
                ORDER BY hits DESC
                LIMIT 10
                """
            )
            top_creds = cur.fetchall()
    return {"total": total, "top_ips": top_ips, "top_creds": top_creds}


def count_recent_failures(src_ip: str, window_minutes: int = 10) -> int:
    """Cuenta intentos fallidos recientes de una IP (ventana en minutos)."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT COUNT(*) AS n
                FROM events
                WHERE src_ip = %s
                  AND event_type = 'cowrie.login.failed'
                  AND ts >= NOW() - (%s * INTERVAL '1 minute')
                """,
                (src_ip, window_minutes),
            )
            return int(cur.fetchone()["n"])


def create_alert(alert_type: str, src_ip: str, severity: str, evidence: dict) -> bool:
    """Crea alerta si no existe una igual (mismo tipo/ip/severidad)."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO alerts (alert_type, src_ip, severity, evidence)
                VALUES (%s, %s, %s, %s)
                ON CONFLICT (alert_type, src_ip, severity) DO NOTHING
                RETURNING id
                """,
                (alert_type, src_ip, severity, json.dumps(evidence)),
            )
            row = cur.fetchone()
        conn.commit()
    return row is not None


def fetch_alerts(limit: int = 50):
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT id, created_at, alert_type, src_ip, severity, evidence
                FROM alerts
                ORDER BY created_at DESC
                LIMIT %s
                """,
                (limit,),
            )
            return cur.fetchall()
