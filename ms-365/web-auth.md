# Protecting the Web UI with Microsoft Entra ID

This guide shows how to protect the DMARC Report Viewer Web UI with Microsoft Entra ID sign-in.
This is separate from Microsoft Graph mailbox access.

Use two identities:

- Web UI app registration: delegated browser sign-in only, no mailbox permissions.
- Mail reader identity: app-only Microsoft Graph `Mail.Read`, scoped in Exchange Online to the report mailbox.

## Minimum Environment Variables

These settings protect only the Web UI. They do not configure mailbox access.

Local development with HTTP:

```shell
WEB_AUTH_MODE=entra
ENTRA_TENANT_ID=<tenant-id>
ENTRA_CLIENT_ID=<web-ui-client-id>
ENTRA_CLIENT_SECRET=<web-ui-client-secret>
ENTRA_REDIRECT_URI=http://localhost:8080/auth/callback
ENTRA_SESSION_SECRET=<random-32-byte-secret>
ENTRA_ALLOW_INSECURE_HTTP=true
```

Azure Container Apps with HTTPS:

```shell
WEB_AUTH_MODE=entra
ENTRA_TENANT_ID=<tenant-id>
ENTRA_CLIENT_ID=<web-ui-client-id>
ENTRA_CLIENT_SECRET=<web-ui-client-secret>
ENTRA_REDIRECT_URI=https://<app-hostname>/auth/callback
ENTRA_SESSION_SECRET=<random-32-byte-secret>
```

Optional app-role enforcement:

```shell
ENTRA_REQUIRED_ROLES=Viewer
```

When `WEB_AUTH_MODE` is not set, the app keeps the existing Basic Auth behavior.
When `WEB_AUTH_MODE=entra`, `HTTP_SERVER_PASSWORD` is not required.

## Minimum Entra Setup

1. Create an app registration for the Web UI.
2. Choose a single-tenant supported account type unless you explicitly need multi-tenant access.
3. In `Authentication`, add a Web platform redirect URI:
   - `http://localhost:8080/auth/callback` for local development.
   - `https://<app-hostname>/auth/callback` for Azure Container Apps.
4. In `Certificates & secrets`, create a client secret and store it outside source control.
5. Record the tenant ID, application/client ID, and client secret for the environment variables.
6. Do not add Microsoft Graph mailbox permissions to this Web UI app registration.
7. Open the Enterprise Application created for the app registration.
8. In `Properties`, set `Assignment required?` to `Yes`.
9. In `Users and groups`, assign only approved users or groups to the Enterprise Application.
10. Optional but recommended: create an app role such as `Viewer`, assign approved users or groups to that role, and set `ENTRA_REQUIRED_ROLES=Viewer`.

No implicit grant setting is required. The application uses the OAuth 2.0 authorization code flow.

## Local Run Example

Web UI auth only:

```shell
docker run --rm \
  -p 8080:8080 \
  -e WEB_AUTH_MODE=entra \
  -e ENTRA_TENANT_ID=<tenant-id> \
  -e ENTRA_CLIENT_ID=<web-ui-client-id> \
  -e ENTRA_CLIENT_SECRET=<web-ui-client-secret> \
  -e ENTRA_REDIRECT_URI=http://localhost:8080/auth/callback \
  -e ENTRA_SESSION_SECRET=<random-32-byte-secret> \
  -e ENTRA_ALLOW_INSECURE_HTTP=true \
  dmarc-report-viewer
```

Combined local example with Microsoft Graph mailbox access:

```shell
docker run --rm \
  -p 8080:8080 \
  -e WEB_AUTH_MODE=entra \
  -e ENTRA_TENANT_ID=<tenant-id> \
  -e ENTRA_CLIENT_ID=<web-ui-client-id> \
  -e ENTRA_CLIENT_SECRET=<web-ui-client-secret> \
  -e ENTRA_REDIRECT_URI=http://localhost:8080/auth/callback \
  -e ENTRA_SESSION_SECRET=<random-32-byte-secret> \
  -e ENTRA_ALLOW_INSECURE_HTTP=true \
  -e MAIL_SOURCE=graph \
  -e GRAPH_AUTH_MODE=client-secret \
  -e GRAPH_TENANT_ID=<tenant-id> \
  -e GRAPH_CLIENT_ID=<mail-reader-client-id> \
  -e GRAPH_CLIENT_SECRET=<mail-reader-client-secret> \
  -e GRAPH_MAILBOX=<dmarc-mailbox@example.com> \
  dmarc-report-viewer
```

Then open `http://localhost:8080/`.
The app redirects unauthenticated users to Microsoft Entra ID.

## Azure Container Apps Notes

Configure the Web UI auth variables on the container app.
Store `ENTRA_CLIENT_SECRET` and `ENTRA_SESSION_SECRET` as Azure Container Apps secrets.

If Azure Container Apps is behind a custom domain, the redirect URI in Entra and `ENTRA_REDIRECT_URI` must use that exact external HTTPS origin and `/auth/callback` path.

Combined Azure Container Apps environment example with managed identity mailbox access:

```shell
WEB_AUTH_MODE=entra
ENTRA_TENANT_ID=<tenant-id>
ENTRA_CLIENT_ID=<web-ui-client-id>
ENTRA_CLIENT_SECRET=<web-ui-client-secret>
ENTRA_REDIRECT_URI=https://<app-hostname>/auth/callback
ENTRA_SESSION_SECRET=<random-32-byte-secret>
MAIL_SOURCE=graph
GRAPH_AUTH_MODE=managed-identity
GRAPH_MAILBOX=<dmarc-mailbox@example.com>
```

For a user-assigned managed identity used by the mail reader, also set:

```shell
GRAPH_CLIENT_ID=<managed-identity-client-id>
```

## Security Notes

- Keep `ENTRA_SESSION_SECRET` random, private, and at least 32 characters long.
- Do not commit real tenant IDs, client IDs, client secrets, redirect hostnames, mailbox addresses, registry names, or resource names.
- Do not use delegated user tokens to read the report mailbox.
- Keep `/health` unauthenticated for container health checks.
