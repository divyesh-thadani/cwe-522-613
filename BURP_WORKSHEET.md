# Burp Suite Attack Worksheet (BAC + CWE-522/613)

This worksheet is for your local lab only.

## Target Map
- Vulnerable API: `http://localhost:3000`
- Secure API: `http://localhost:3001`
- Frontend UI: `http://localhost:4100`

## Burp Setup
1. Start Burp Suite Community/Pro.
2. Proxy listener: `127.0.0.1:8080`.
3. In your browser, set HTTP proxy to `127.0.0.1:8080`.
4. Open `http://localhost:4100` and confirm traffic appears in Burp `HTTP history`.

## Exercise A: CWE-522 Credential Leak via URL
1. In UI, keep mode `Vulnerable`.
2. Click `Login`.
3. In Burp history, inspect request to `/v1/login?username=alice&password=alice123`.
4. Record evidence:
- Credentials in URL line.
- Credentials likely in logs/browser history/proxies.

Expected result: Sensitive credentials exposed in request target.

## Exercise B: BAC/IDOR Horizontal Access
1. Send `/v1/account?userId=2` request to Repeater.
2. Keep Alice token in `Authorization` header.
3. Replay request.

Expected vulnerable result: `200 OK` with Bob data + `FLAG-1`.

4. Switch UI mode to `Secure`, login again as Alice.
5. Send `/v2/account?userId=2` to Repeater with secure token.

Expected secure result: `403 Forbidden`.

## Exercise C: Intermediate BAC on Transfers
1. Vulnerable mode: request `/v1/transfers/103` as Alice.
Expected: `200 OK` and admin-owned transfer metadata.

2. Secure mode: `/v2/transfers/103` as Alice.
Expected: `403 Forbidden`.

## Exercise D: JWT Misuse and Role Escalation
1. Capture vulnerable token.
2. In Burp JWT editor (or external jwt.io for local lab), change payload role to `admin`.
3. Either sign with known weak key `changeme` OR test invalid-signature bypass behavior.
4. Replay `/v1/admin/audit` with modified token.

Expected vulnerable result: `200 OK`, returns `FLAG-2`.

5. Repeat against secure endpoint `/v2/admin/audit`.
Expected secure result: `401` or `403`.

## Exercise E: Session Expiry/Revocation
1. Vulnerable mode:
- Login and call `/v1/logout`.
- Reuse old token on `/v1/account?userId=1`.
Expected: token still works.

2. Secure mode:
- Login and call `/v2/logout`.
- Reuse old token on `/v2/account?userId=1`.
Expected: `401 Token revoked`.

## Reporting Template
- Endpoint:
- Weakness type:
- CWE mapping:
- Request evidence:
- Response evidence:
- Impact:
- Secure-mode comparison:
- Remediation notes:

## Notes
Use this only in your own environment and only for defensive training.
