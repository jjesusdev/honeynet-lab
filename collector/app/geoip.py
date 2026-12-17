"""
Enriquecimiento de IP (geo/ASN).

MVP: usa la API pública de ip-api.com (sin clave, límite de uso).
En producción: reemplazar por base local MaxMind GeoLite2 para no depender
de servicios externos ni filtrar IPs.
"""
from __future__ import annotations
import requests

_cache: dict[str, dict] = {}


def lookup(ip: str | None) -> dict:
    if not ip:
        return {}
    if ip in _cache:
        return _cache[ip]
    # IPs privadas/locales no se consultan
    if ip.startswith(("10.", "127.", "192.168.", "172.16.", "::1", "fe80:")):
        return {}
    try:
        resp = requests.get(
            f"http://ip-api.com/json/{ip}",
            params={"fields": "status,country,city,lat,lon,as,isp"},
            timeout=3,
        )
        data = resp.json()
        if data.get("status") == "success":
            result = {
                "geo_country": data.get("country"),
                "geo_city": data.get("city"),
                "geo_lat": data.get("lat"),
                "geo_lon": data.get("lon"),
                "asn": data.get("as"),
                "isp": data.get("isp"),
            }
            _cache[ip] = result
            return result
    except Exception:
        # Enriquecimiento best-effort: no romper la ingesta por un fallo de red
        return {}
    return {}
