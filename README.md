# BAC Home Lab (Exploit + Fix) - CWE-522 / CWE-613 Combo

This project includes two API implementations side-by-side plus a frontend lab console.

- Vulnerable API (`/v1`): intentionally broken for exploit practice.
- Secure API (`/v2`): patched implementation to validate fixes.
- Frontend UI: quick attack surface to drive requests through Burp.

## Stack
- Node.js + Express
- JWT auth flow
- In-memory data model for safe local training

## Run with Docker Compose (recommended)

```bash
docker compose up --build
```

Open:
- Frontend UI: `http://localhost:4100`
- Vulnerable API: `http://localhost:3000`
- Secure API: `http://localhost:3001`

Stop:

```bash
docker compose down
```

## Run without Docker

```bash
npm install
npm run start:vuln
npm run start:secure
npm run start:ui
```

## What Is Intentionally Vulnerable (`src/app.js`)
1. `GET /v1/login` accepts credentials in URL query params (`CWE-522`).
2. JWT secret is weak and static (`changeme`).
3. Token lifetime is 30 days and refresh logic lacks proper session controls (`CWE-613`).
4. Auth middleware falls back to `jwt.decode()` if verify fails.
5. Missing object ownership checks (`/v1/account`, `/v1/transfers/:id`).
6. Logout does not invalidate tokens.

## What Is Patched (`src/secure-app.js`)
1. `POST /v2/login` with JSON body credentials.
2. Strong secret generation if env secret not provided.
3. 10-minute access token and refresh-token rotation.
4. Token revocation by `jti` on logout.
5. Strict `jwt.verify()` with issuer and audience checks.
6. Ownership and role checks for account/transfer/admin routes.

## Practice Flow
1. Exploit vulnerable mode from UI and Burp.
2. Re-run same requests in secure mode.
3. Compare status codes/data exposure.
4. Write findings with before/after evidence.

## Burp Worksheet
Use the dedicated guide:
- [BURP_WORKSHEET.md](./BURP_WORKSHEET.md)

## Optional Environment Variables
- `PORT` for vulnerable API (default `3000`)
- `SECURE_PORT` for secure API (default `3001`)
- `FRONTEND_PORT` for UI (default `4100`)
- `JWT_SECRET` for secure API signing key

## Safety
Use this lab only on your own machine/network for defensive learning.
