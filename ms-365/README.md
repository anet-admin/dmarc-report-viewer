# Microsoft 365 Notes

The recommended Microsoft 365 setup is direct Microsoft Graph mailbox access.
Use this for new deployments instead of an IMAP proxy.

## Recommended: Microsoft Graph

Use `MAIL_SOURCE=graph` to read the report mailbox directly through Microsoft Graph.
The app uses application permissions, so it can run headlessly in containers and scheduled environments.

See [Microsoft 365 Mail Access with Microsoft Graph](graph.md) for:

- Required `GRAPH_*` environment variables.
- Managed identity and client-secret options.
- Microsoft Graph `Mail.Read` application permission.
- Exchange Online mailbox scoping with RBAC for Applications.

## Optional: Web UI Entra Sign-In

Mailbox access and Web UI sign-in are separate concerns.
If you want Microsoft Entra ID login for the Web UI instead of Basic Auth, see [Protecting the Web UI with Microsoft Entra ID](web-auth.md).

## Legacy: DavMail IMAP Proxy

The DavMail IMAP proxy example is kept for reference only and is not recommended for new deployments.
It uses delegated IMAP access and requires a separate proxy container.

Legacy files:

- [docker-compose.yml](docker-compose.yml)
- [davmail.properties](davmail.properties)
