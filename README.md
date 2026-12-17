# Honeynet Lab

Plataforma MVP de ciberseguridad activa: un **honeypot** (trampa) atrae intentos de ataque, un **colector** los normaliza y guarda, y un **dashboard** los muestra en un mapa en tiempo real.

> Proyecto educativo/defensivo. El objetivo es observar y aprender del tráfico malicioso en un entorno controlado.

## Qué incluye (MVP local)

- **Cowrie**: honeypot SSH/Telnet.
- **Collector (Python + FastAPI)**: lee logs JSON, enriquece IP (geo), guarda en Postgres y detecta fuerza bruta.
- **Dashboard web**: mapa (Leaflet) + alertas + tabla de eventos en vivo.
- **Grafana**: listo para crear paneles sobre Postgres.
- **Postgres**: almacenamiento de eventos y alertas.

## Arquitectura

```text
[Internet/bots]
      |
  [Cowrie :2222/:2223]
      |
  cowrie.json
      |
 [Collector Python] -> [Postgres] -> [API /api/*] -> [Dashboard mapa]
                                        \
                                         -> [Grafana :3000]
```

Más detalle en `docs/arquitectura.md`.

## Requisitos

- Docker y Docker Compose
- (Opcional) Python 3.12+ si quieres correr el collector fuera de Docker

## Cómo levantarlo

1. Copia las variables de entorno:

   ```bash
   cp .env.example .env
   ```

2. Levanta los servicios:

   ```bash
   docker compose up -d --build
   ```

3. Abre:
   - Dashboard/mapa: http://localhost:8000
   - API salud: http://localhost:8000/api/health
   - API alertas: http://localhost:8000/api/alerts
   - Grafana: http://localhost:3000 (usuario `admin`, clave `admin`)

## Cómo probar que captura eventos

Desde otra terminal, intenta conectarte al SSH falso (la clave no importa, es una trampa):

```bash
ssh -p 2222 root@localhost
```

Prueba varias contraseñas. Luego recarga el dashboard y deberías ver los intentos.

## Estructura

```text
honeynet-lab/
  docker-compose.yml
  .env.example
  collector/           # ingesta + API
    app/
      main.py          # tail del log + API FastAPI
      db.py            # esquema e inserción en Postgres
      geoip.py         # enriquecimiento de IP (MVP)
  dashboard/           # mapa web estático
  grafana/             # provisioning de datasource
  docs/
    arquitectura.md
```

## Notas de seguridad (importante)

- Esto es un **laboratorio**. No expongas tu máquina personal a internet sin aislarla.
- En la nube: usa una red aislada, grupos de seguridad estrictos, y nunca reutilices credenciales reales.
- El enriquecimiento de IP usa un servicio público en el MVP; en producción se recomienda base local (GeoLite2).
- No guardes secretos reales en el repo. Usa `.env` (ignorado por git).

## Detector de fuerza bruta (MVP)

Regla simple: si una misma IP genera `N` fallos de login (`cowrie.login.failed`) en una ventana de `M` minutos, se crea una alerta en la tabla `alerts` y se muestra en el dashboard.

Se ajusta por variables de entorno:
- `BRUTE_FORCE_THRESHOLD` (por defecto `5`)
- `BRUTE_FORCE_WINDOW_MINUTES` (por defecto `10`)

## Roadmap

- [x] Detector de fuerza bruta + alertas (MVP)
- [ ] Honeypot adicional (Dionaea)
- [ ] Terraform para desplegar en AWS/GCP
- [ ] CI/CD (lint, tests, build, deploy)
- [ ] Paneles Grafana versionados
