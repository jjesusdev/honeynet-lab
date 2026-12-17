# Arquitectura (MVP)

## Flujo de datos

1. **Cowrie** expone servicios falsos (SSH en 2222, Telnet en 2223) y registra cada interacción en un log JSON.
2. **Collector (Python)** lee el log en modo continuo, normaliza los eventos, enriquece la IP (geo) y los guarda en **Postgres**.
3. **API (FastAPI)** expone `/api/events` y `/api/stats` para el dashboard.
4. **Dashboard web** (Leaflet) muestra el mapa y los últimos eventos.
5. **Grafana** se conecta a Postgres para paneles más avanzados.

## Decisiones del MVP

- **Cowrie**: honeypot maduro para SSH/Telnet, buen volumen de señal.
- **Postgres**: simple de operar, sirve tanto para la app como para Grafana.
- **Enriquecimiento por API pública** en el MVP; en la fase de nube se cambia a GeoLite2 local (MaxMind) para no depender de terceros.
- **Idempotencia** por `event_id` para evitar duplicados al reiniciar el collector.

## Siguientes pasos (roadmap técnico)

- Detector de fuerza bruta (umbral por IP/ventana de tiempo) y alerta.
- Segundo honeypot (Dionaea) para otros protocolos.
- Terraform (AWS/GCP): VPC, SG, EC2/VM por honeypot, envío de logs a un colector central.
- CI/CD: lint + tests + build de imagen + despliegue.
- Hardening: red aislada, no exponer el colector, secretos en gestor (no en `.env`).
