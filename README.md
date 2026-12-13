# UPI Offline Mesh backend

Demo accounts and demo money only.

## Run

    export UPIMESH_ADMIN_TOKEN=$(openssl rand -hex 24)
    echo $UPIMESH_ADMIN_TOKEN
    ./run.sh                      # JDK 17+ only (tested route)
    # or: mvn spring-boot:run     # Spring Boot (not yet run; see Testing)

Console: http://localhost:8081/ (enter the admin token).
For phones, run `cloudflared tunnel --url http://localhost:8081` and enter the HTTPS URL in Setup.

Settings: `PORT`, `UPIMESH_REVIEW` (default true), `UPIMESH_DATA_DIR` (default `~/.upimesh-server`).
For local phone testing, run `cloudflared tunnel --url http://localhost:8081` and use the HTTPS tunnel URL in Setup. The standalone `./run.sh` server listens on localhost; the Spring Boot adapter binds to all interfaces by default.

## Deploy to Render

1. Push this repository, including `render.yaml` and `Dockerfile`, to GitHub.
2. In Render, choose **New +** > **Blueprint**, connect GitHub, and select this repository.
3. Review the `upimesh-backend` service and apply the Blueprint. Render builds the Docker image, generates `UPIMESH_ADMIN_TOKEN`, attaches persistent storage at `/var/data`, and deploys on each commit to the selected branch.
4. Open the service's `onrender.com` URL and enter the generated `UPIMESH_ADMIN_TOKEN` from the Render service's Environment page to connect.

The Blueprint uses a paid web-service plan because Render persistent disks are not available on free web services. The disk preserves the app's file-based state across deploys and restarts. Keep this service at one instance; the app stores its data in a single local file. This demo is not intended for real accounts, money, or UPI PINs.

## Endpoints

Phones (no token):

| Route | Purpose |
| --- | --- |
| GET /api/health | Status, review mode, key fingerprints |
| GET /api/keys/public | Encryption and receipt public keys |
| POST /api/devices/register | Link a phone to an account |
| POST /api/devices/deregister | Unlink, with PIN |
| POST /api/accounts/balance | Balance, with PIN |
| POST /api/bridge/ingest | Upload a packet: 200 receipt or 202 pending |
| GET /api/receipts/{packetHash} | Signed receipt or 404 |

Request and response formats follow `docs/BACKEND_API_CONTRACT.md` in the app repository.

Operator (header `X-Admin-Token`):

| Route | Purpose |
| --- | --- |
| GET /api/review | Queued requests |
| POST /api/review/{packetHash}/send or /decline | Release the reply |
| POST /api/review/mode `{"enabled":true}` | Review mode on or off |
| GET /api/transactions, /api/logs, /api/stream | History and live events |
| GET /api/accounts/summary, /api/admin/accounts | Accounts; the second includes enrolment codes |
| GET /api/accounts/{vpa}, /api/accounts/{vpa}/balance | Balance |
| DELETE /api/devices/{deviceId} | Remove a lost phone |
| POST /api/admin/accounts/{vpa}/unlock | Clear a PIN lock |
| POST /api/admin/users `{"vpa","name","bank","balance"}` | Add a demo user |
| DELETE /api/admin/users/{vpa} | Remove a user |

## Testing

`./test.sh` checks the endpoint rules in `core/` with the JDK alone.
The Spring Boot adapter in `web/` has only been type-checked against stand-in classes.

## Limits

- One server process. State is one file, rewritten on each change.
- No request rate limiting.
- Demo data: do not use real accounts, money or UPI PINs.
