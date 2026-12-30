use crate::config::{Configuration, GraphAuthMode};
use crate::hasher::create_hash;
use crate::http_client::http_request_with_max_response_size;
use crate::mail::Mail;
use anyhow::{Context, Result, bail, ensure};
use chrono::DateTime;
use hyper::{Method, StatusCode};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::env;
use tracing::{debug, info, trace, warn};
use urlencoding::encode;

const GRAPH_RESOURCE: &str = "https://graph.microsoft.com";
const GRAPH_SCOPE: &str = "https://graph.microsoft.com/.default";
const GRAPH_BASE_URL: &str = "https://graph.microsoft.com/v1.0";

/// Pages contain the metadata of up to 999 messages, each with any number of recipients
const MAX_PAGE_SIZE: usize = 16 * 1024 * 1024;

pub async fn get_mails(
    config: &Configuration,
    graph_folder: &str,
) -> Result<HashMap<String, Mail>> {
    let mailbox = config
        .graph_mailbox
        .as_ref()
        .context("GRAPH_MAILBOX is required for Microsoft Graph mail source")?;
    let token = get_access_token(config)
        .await
        .context("Failed to get Microsoft Graph access token")?;

    let (mut mails, graph_message_ids) = list_messages(config, &token, mailbox, graph_folder)
        .await
        .context("Failed to list messages from Microsoft Graph")?;
    info!("Downloaded metadata of {} mails", mails.len());

    let ids: Vec<String> = mails
        .values()
        .filter(|m| !m.oversized)
        .map(|m| m.id.clone())
        .collect();
    if !ids.is_empty() {
        for id in ids {
            let Some(mail) = mails.get_mut(&id) else {
                warn!("Cannot find mail entry for ID {id}");
                continue;
            };
            let Some(graph_message_id) = graph_message_ids.get(&id) else {
                warn!("Cannot find Graph message ID for mail ID {id}");
                continue;
            };
            let body = match get_message_mime(
                &token,
                mailbox,
                graph_message_id,
                config.max_mail_size + 1,
            )
            .await
            {
                Ok(body) => body,
                Err(err) if is_response_too_big(&err) => {
                    mail.size = config.max_mail_size + 1;
                    mail.oversized = true;
                    warn!(
                        "Graph mail with UID {} exceeded the maximum mail body size and is oversized",
                        mail.uid
                    );
                    continue;
                }
                Err(err) => {
                    return Err(err).context("Failed to fetch message MIME from Microsoft Graph");
                }
            };

            mail.size = body.len();
            mail.oversized = body.len() > config.max_mail_size;
            if mail.oversized {
                warn!(
                    "Graph mail with UID {} was bigger than expected and is oversized",
                    mail.uid
                );
            } else {
                trace!(
                    "Fetched Graph mail with UID {} and size {} from {}",
                    mail.uid, mail.size, mail.sender
                );
                mail.body = Some(body);
            }
        }
        info!("Downloaded {} mails", mails.len());
    }

    Ok(mails)
}

async fn get_access_token(config: &Configuration) -> Result<String> {
    match config.graph_auth_mode {
        GraphAuthMode::ManagedIdentity => get_managed_identity_token(config).await,
        GraphAuthMode::ClientSecret => get_client_secret_token(config).await,
    }
}

async fn get_client_secret_token(config: &Configuration) -> Result<String> {
    let tenant_id = config
        .graph_tenant_id
        .as_ref()
        .context("GRAPH_TENANT_ID is required for client-secret auth")?;
    let client_id = config
        .graph_client_id
        .as_ref()
        .context("GRAPH_CLIENT_ID is required for client-secret auth")?;
    let client_secret = config
        .graph_client_secret
        .as_ref()
        .context("GRAPH_CLIENT_SECRET is required for client-secret auth")?;

    let url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        encode(tenant_id)
    );
    let body = format!(
        "client_id={}&scope={}&client_secret={}&grant_type=client_credentials",
        encode(client_id),
        encode(GRAPH_SCOPE),
        encode(client_secret)
    );
    let mut headers = HashMap::new();
    headers.insert(
        String::from("content-type"),
        String::from("application/x-www-form-urlencoded"),
    );

    let token_response: TokenResponse =
        request_json(Method::POST, &url, &headers, body.into_bytes(), 64 * 1024)
            .await
            .context("Failed to request token with client-secret auth")?;
    Ok(token_response.access_token)
}

async fn get_managed_identity_token(config: &Configuration) -> Result<String> {
    if let (Ok(endpoint), Ok(identity_header)) =
        (env::var("IDENTITY_ENDPOINT"), env::var("IDENTITY_HEADER"))
    {
        debug!("Requesting managed identity token from Azure Container Apps endpoint");
        let mut url = format!(
            "{}?api-version=2019-08-01&resource={}",
            endpoint,
            encode(GRAPH_RESOURCE)
        );
        if let Some(client_id) = &config.graph_client_id {
            url.push_str("&client_id=");
            url.push_str(&encode(client_id));
        }
        let mut headers = HashMap::new();
        headers.insert(String::from("x-identity-header"), identity_header);
        let token_response: TokenResponse =
            request_json(Method::GET, &url, &headers, Vec::new(), 64 * 1024)
                .await
                .context("Failed to request managed identity token from Azure Container Apps")?;
        return Ok(token_response.access_token);
    }

    debug!("Requesting managed identity token from Azure Instance Metadata Service");
    let mut url = format!(
        "http://169.254.169.254/metadata/identity/oauth2/token?api-version=2018-02-01&resource={}",
        encode(GRAPH_RESOURCE)
    );
    if let Some(client_id) = &config.graph_client_id {
        url.push_str("&client_id=");
        url.push_str(&encode(client_id));
    }
    let mut headers = HashMap::new();
    headers.insert(String::from("metadata"), String::from("true"));
    let token_response: TokenResponse =
        request_json(Method::GET, &url, &headers, Vec::new(), 64 * 1024)
            .await
            .context("Failed to request managed identity token from IMDS")?;
    Ok(token_response.access_token)
}

async fn list_messages(
    config: &Configuration,
    token: &str,
    mailbox: &str,
    folder: &str,
) -> Result<(HashMap<String, Mail>, HashMap<String, String>)> {
    ensure!(
        config.imap_chunk_size > 0,
        "IMAP Chunk size must be non-zero"
    );
    let page_size = config.imap_chunk_size.min(999);
    let encoded_mailbox = encode(mailbox);
    let encoded_folder = encode(folder);
    let mut url = format!(
        "{GRAPH_BASE_URL}/users/{encoded_mailbox}/mailFolders/{encoded_folder}/messages\
         ?$select=id,receivedDateTime,subject,from,toRecipients&$top={page_size}"
    );
    let mut mails = HashMap::new();
    let mut graph_message_ids = HashMap::new();

    loop {
        let response: GraphMessagesResponse = graph_request_json(token, &url, MAX_PAGE_SIZE)
            .await
            .context("Failed to request message page from Microsoft Graph")?;
        for message in response.value {
            let mail = graph_message_to_mail(&message, mailbox, folder)
                .context("Failed to convert Graph message to mail metadata")?;
            graph_message_ids.insert(mail.id.clone(), message.id);
            mails.insert(mail.id.clone(), mail);
        }
        let Some(next_link) = response.next_link else {
            break;
        };
        url = next_link;
    }

    Ok((mails, graph_message_ids))
}

async fn get_message_mime(
    token: &str,
    mailbox: &str,
    message_id: &str,
    max_response_size: usize,
) -> Result<Vec<u8>> {
    let url = format!(
        "{GRAPH_BASE_URL}/users/{}/messages/{}/$value",
        encode(mailbox),
        encode(message_id)
    );
    graph_request_bytes(token, &url, max_response_size).await
}

async fn graph_request_json<T: for<'de> Deserialize<'de>>(
    token: &str,
    url: &str,
    max_response_size: usize,
) -> Result<T> {
    let mut headers = graph_headers(token);
    headers.insert(String::from("accept"), String::from("application/json"));
    let body = graph_request_bytes_with_headers(url, &headers, Vec::new(), max_response_size)
        .await
        .context("Failed to request JSON from Microsoft Graph")?;
    let result = serde_json::from_slice(&body).context("Failed to parse Microsoft Graph JSON")?;
    Ok(result)
}

async fn graph_request_bytes(token: &str, url: &str, max_response_size: usize) -> Result<Vec<u8>> {
    let mut headers = graph_headers(token);
    headers.insert(
        String::from("accept"),
        String::from("application/octet-stream"),
    );
    graph_request_bytes_with_headers(url, &headers, Vec::new(), max_response_size).await
}

async fn request_json<T: for<'de> Deserialize<'de>>(
    method: Method,
    url: &str,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
    max_response_size: usize,
) -> Result<T> {
    let (status, _, body) =
        http_request_with_max_response_size(method, url, headers, body, max_response_size)
            .await
            .context("HTTP request failed")?;
    ensure_success(status, &body)?;
    let result = serde_json::from_slice(&body).context("Failed to parse JSON response")?;
    Ok(result)
}

async fn graph_request_bytes_with_headers(
    url: &str,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
    max_response_size: usize,
) -> Result<Vec<u8>> {
    let (status, _, body) =
        http_request_with_max_response_size(Method::GET, url, headers, body, max_response_size)
            .await
            .context("Microsoft Graph HTTP request failed")?;
    ensure_success(status, &body)?;
    Ok(body)
}

fn graph_headers(token: &str) -> HashMap<String, String> {
    let mut headers = HashMap::new();
    headers.insert(String::from("authorization"), format!("Bearer {token}"));
    headers
}

fn ensure_success(status: StatusCode, body: &[u8]) -> Result<()> {
    if status.is_success() {
        return Ok(());
    }
    let body = String::from_utf8_lossy(body);
    bail!("HTTP request failed with status {status}: {body}");
}

fn is_response_too_big(err: &anyhow::Error) -> bool {
    err.chain()
        .any(|cause| cause.to_string().contains("HTTP response too big"))
}

fn graph_message_to_mail(message: &GraphMessage, mailbox: &str, folder: &str) -> Result<Mail> {
    let uid = uid_from_graph_id(&message.id);
    let id = create_hash(&[message.id.as_bytes(), mailbox.as_bytes(), folder.as_bytes()]);
    let date = message
        .received_date_time
        .as_deref()
        .and_then(|date| DateTime::parse_from_rfc3339(date).ok())
        .map(|date| date.timestamp())
        .unwrap_or(0);
    Ok(Mail {
        id,
        account: mailbox.to_string(),
        folder: folder.to_string(),
        source_folder: folder.to_string(),
        body: None,
        uid,
        sender: message
            .from
            .as_ref()
            .map(email_recipient_to_string)
            .unwrap_or_else(|| String::from("n/a")),
        to: message
            .to_recipients
            .as_deref()
            .map(email_recipients_to_string)
            .filter(|value| !value.is_empty())
            .unwrap_or_else(|| String::from("n/a")),
        subject: message
            .subject
            .clone()
            .unwrap_or_else(|| String::from("n/a")),
        date,
        size: 0,
        oversized: false,
        xml_files: 0,
        json_files: 0,
        xml_parsing_errors: 0,
        json_parsing_errors: 0,
        dmarc_duplicates: Vec::new(),
        tls_duplicates: Vec::new(),
    })
}

fn uid_from_graph_id(id: &str) -> u32 {
    let hash = Sha256::digest(id.as_bytes());
    u32::from_le_bytes([hash[0], hash[1], hash[2], hash[3]])
}

fn email_recipients_to_string(recipients: &[GraphRecipient]) -> String {
    recipients
        .iter()
        .map(email_recipient_to_string)
        .collect::<Vec<String>>()
        .join("; ")
}

fn email_recipient_to_string(recipient: &GraphRecipient) -> String {
    recipient
        .email_address
        .as_ref()
        .and_then(|email| email.address.clone())
        .unwrap_or_else(|| String::from("n/a"))
}

#[derive(Deserialize)]
struct TokenResponse {
    access_token: String,
}

#[derive(Deserialize)]
struct GraphMessagesResponse {
    #[serde(rename = "@odata.nextLink")]
    next_link: Option<String>,
    value: Vec<GraphMessage>,
}

#[derive(Deserialize)]
struct GraphMessage {
    id: String,
    subject: Option<String>,
    #[serde(rename = "receivedDateTime")]
    received_date_time: Option<String>,
    from: Option<GraphRecipient>,
    #[serde(rename = "toRecipients")]
    to_recipients: Option<Vec<GraphRecipient>>,
}

#[derive(Deserialize)]
struct GraphRecipient {
    #[serde(rename = "emailAddress")]
    email_address: Option<GraphEmailAddress>,
}

#[derive(Deserialize)]
struct GraphEmailAddress {
    address: Option<String>,
}
