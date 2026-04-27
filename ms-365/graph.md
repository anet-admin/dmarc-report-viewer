# Microsoft 365 Mail Access with Microsoft Graph

This guide shows how to run DMARC Report Viewer against a Microsoft 365 mailbox without an IMAP proxy.
It uses Microsoft Graph application permissions so the container can run headlessly.
All values below are placeholders and should be replaced with tenant-specific values outside of source control.

## Security Model

Use `MAIL_SOURCE=graph` when the reports mailbox is hosted in Exchange Online.
The application reads one configured mailbox with Microsoft Graph and fetches each message as MIME so the existing DMARC and SMTP TLS report parser can process attachments normally.

For least privilege:

- Grant only the Microsoft Graph `Mail.Read` application permission.
- Restrict the application to the report mailbox with Exchange Online application access policy or Exchange RBAC for Applications.
- Store secrets in Azure Container Apps secrets or a local `.env` file that is not committed.
- Prefer managed identity in Azure. Use client-secret auth only for local development or environments where managed identity is unavailable.

## Configuration

Minimum application settings for Graph mode:

```shell
MAIL_SOURCE=graph
GRAPH_MAILBOX=<dmarc-mailbox@example.com>
```

`GRAPH_AUTH_MODE` defaults to `managed-identity`, and `GRAPH_FOLDER` defaults to `inbox`.
Web UI authentication is configured separately. By default the app uses Basic Auth, which requires
`HTTP_SERVER_PASSWORD`. To use Microsoft Entra ID sign-in for the Web UI, set `WEB_AUTH_MODE=entra`
and follow [the Web UI Entra authentication guide](web-auth.md).

### ID Reference

The Graph mail reader identity is separate from the Web UI sign-in app.

- `GRAPH_TENANT_ID`: Microsoft Entra tenant/directory ID. Required only for `GRAPH_AUTH_MODE=client-secret`.
- `GRAPH_CLIENT_ID`: For `client-secret`, the mail reader app registration's application/client ID. For user-assigned managed identity, the managed identity client ID. Do not set this for system-assigned managed identity.
- `GRAPH_CLIENT_SECRET`: Client secret from the mail reader app registration. Required only for `client-secret`.
- `GRAPH_MAILBOX`: User principal name or mailbox SMTP address to read, such as `dmarc-reports@example.com`.

For Exchange mailbox scoping, `AppId` means application/client ID, while `ObjectId` means the Enterprise Application/service principal object ID.

Minimum local development settings with client-secret auth:

```shell
MAIL_SOURCE=graph
GRAPH_AUTH_MODE=client-secret
GRAPH_TENANT_ID=<tenant-id>
GRAPH_CLIENT_ID=<client-id>
GRAPH_CLIENT_SECRET=<client-secret>
GRAPH_MAILBOX=<dmarc-mailbox@example.com>
```

Minimum managed identity settings with a system-assigned managed identity:

```shell
MAIL_SOURCE=graph
GRAPH_AUTH_MODE=managed-identity
GRAPH_MAILBOX=<dmarc-mailbox@example.com>
```

For a user-assigned managed identity, also set:

```shell
GRAPH_CLIENT_ID=<managed-identity-client-id>
```

Optional dedicated folders:

```shell
GRAPH_FOLDER_DMARC=<dmarc-folder-id-or-well-known-name>
GRAPH_FOLDER_TLS=<tls-folder-id-or-well-known-name>
```

Microsoft Graph supports well-known folder names such as `inbox`.
For custom folders, use the folder ID returned by Microsoft Graph.

## Local Development

For local development, create an Entra app registration and use client-secret auth.

Minimum Entra setup:

1. Create a single-tenant app registration.
2. Add Microsoft Graph application permission `Mail.Read`.
3. Grant admin consent for the tenant.
4. Create a client secret and store it outside source control.
5. Configure Exchange Online mailbox scoping as described below.

After setup is complete, run locally with client-secret auth:

```shell
docker run --rm \
  -e MAIL_SOURCE=graph \
  -e GRAPH_AUTH_MODE=client-secret \
  -e GRAPH_TENANT_ID=<tenant-id> \
  -e GRAPH_CLIENT_ID=<client-id> \
  -e GRAPH_CLIENT_SECRET=<client-secret> \
  -e GRAPH_MAILBOX=<dmarc-mailbox@example.com> \
  -e HTTP_SERVER_USER=<webui-user> \
  -e HTTP_SERVER_PASSWORD=<webui-password> \
  -p 8080:8080 \
  dmarc-report-viewer
```

Do not commit real `.env` files, tenant IDs, client IDs, client secrets, mailbox addresses, registry names, or resource names.

## Managed Identity Deployments

On Azure hosts that support managed identity, prefer a system-assigned or user-assigned managed identity for mailbox access.
The deployment target may be Azure Container Apps, App Service, Container Instances, or another environment that exposes a managed identity token endpoint.

Minimum setup:

1. Enable a system-assigned managed identity on the workload, or attach a user-assigned managed identity.
2. Grant the managed identity Microsoft Graph application role `Mail.Read`.
3. Configure Exchange Online mailbox scoping as described below.
4. Set the minimum Graph mode environment variables on the workload.

For system-assigned managed identity:

```shell
MAIL_SOURCE=graph
GRAPH_AUTH_MODE=managed-identity
GRAPH_MAILBOX=<dmarc-mailbox@example.com>
HTTP_SERVER_PASSWORD=<webui-password>
```

For user-assigned managed identity, also set:

```shell
GRAPH_CLIENT_ID=<managed-identity-client-id>
```

Do not set `GRAPH_CLIENT_ID` for system-assigned managed identity. If it is set, Azure treats it as a request for a specific user-assigned identity.

Example image build and push flow with Azure Container Registry:

```shell
az acr login --name <registry-name>
docker build -t <registry-name>.azurecr.io/dmarc-report-viewer:<tag> .
docker push <registry-name>.azurecr.io/dmarc-report-viewer:<tag>
```

You can also build in ACR:

```shell
az acr build \
  --registry <registry-name> \
  --image dmarc-report-viewer:<tag> \
  .
```

Configure your container platform with environment variables and secrets using placeholder-specific values for your tenant.
Use your platform's secret store for `HTTP_SERVER_PASSWORD` and any client secret used outside managed identity.

One way to grant Microsoft Graph `Mail.Read` to a managed identity is with Microsoft Graph PowerShell:

```powershell
Connect-MgGraph -Scopes "AppRoleAssignment.ReadWrite.All", "Application.Read.All"

$graphServicePrincipal = Get-MgServicePrincipal -Filter "appId eq '00000003-0000-0000-c000-000000000000'"
$mailReadRole = $graphServicePrincipal.AppRoles |
  Where-Object { $_.Value -eq "Mail.Read" -and $_.AllowedMemberTypes -contains "Application" }

New-MgServicePrincipalAppRoleAssignment `
  -ServicePrincipalId <managed-identity-service-principal-object-id> `
  -PrincipalId <managed-identity-service-principal-object-id> `
  -ResourceId $graphServicePrincipal.Id `
  -AppRoleId $mailReadRole.Id
```

## Mailbox Scoping

Microsoft Graph application permissions are tenant-wide unless Exchange Online restricts the app.
Before deploying, configure Exchange Online so the application can read only the report mailbox.

The recommended Exchange Online approach is RBAC for Applications:

```powershell
Connect-ExchangeOnline

New-ServicePrincipal `
  -AppId <mail-reader-application-or-managed-identity-client-id> `
  -ObjectId <mail-reader-enterprise-application-or-service-principal-object-id> `
  -DisplayName <mail-reader-display-name>

New-ManagementScope `
  -Name <mailbox-scope-name> `
  -RecipientRestrictionFilter "PrimarySmtpAddress -eq '<dmarc-mailbox@example.com>'"

New-ManagementRoleAssignment `
  -Name <role-assignment-name> `
  -Role "Application Mail.Read" `
  -App <mail-reader-enterprise-application-or-service-principal-object-id> `
  -CustomResourceScope <mailbox-scope-name>
```

Use the same mail reader identity throughout:

- Client-secret app registration: `-AppId` is the app registration application/client ID, and `-ObjectId`/`-App` is its Enterprise Application object ID.
- System-assigned managed identity: `-AppId` is the managed identity service principal app ID, and `-ObjectId`/`-App` is the managed identity principal/object ID.
- User-assigned managed identity: `-AppId` is the managed identity client ID, and `-ObjectId`/`-App` is the managed identity principal/object ID.

Validate the restriction by confirming the app can read `<dmarc-mailbox@example.com>` and cannot read another mailbox.
Keep tenant-specific commands and identifiers in private deployment notes, not in this public repository.
