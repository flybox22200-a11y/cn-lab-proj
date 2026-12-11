# Railway deployment

The root Dockerfile builds a static Next.js dashboard and serves it alongside FastAPI in one container. Browser requests use the site's own HTTPS/WSS origin. The exact Railway public domain is allowed; other hosts and origins remain blocked.

Service settings: repository root `/` (not `/backend`), Dockerfile path `Dockerfile`, empty start-command override, healthcheck `/api/v1/health`, one replica. The service target port must match `PORT` (8080 here).

The Dockerfile enables hosted demo mode. Public sessions contain synthetic metadata only, use an in-memory database, and reset on restart. Visitors share the active session. Live capture, network diagnostics and settings writes are blocked server-side. Up to twenty recent sample sessions are retained. Local execution retains the original capture and diagnostic behavior.

After linking the intended service, deploy from the repository root with `railway up --detach`. GitHub deployments use the same Dockerfile once the service root is corrected.
