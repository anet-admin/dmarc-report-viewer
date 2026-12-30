use anyhow::{Context, Result, bail, ensure};
use http_body_util::{BodyExt, Full};
use hyper::body::Bytes;
use hyper::client::conn::http1;
use hyper::http::uri::Scheme;
use hyper::{HeaderMap, Method, Request, StatusCode, Uri};
use hyper_util::rt::TokioIo;
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::time::timeout;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls::crypto::aws_lc_rs::default_provider;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::rustls::{ClientConfig, RootCertStore};
use tokio_util::either::Either;
use tracing::error;

/// Maximum time to wait for the connection, the response headers and each piece of the body.
/// Without this limit an unresponsive server would block the caller forever!
const TIMEOUT: Duration = Duration::from_secs(60);

pub async fn http_request(
    method: Method,
    url: &str,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
    http_request_with_max_response_size(method, url, headers, body, 1024 * 1024).await
}

pub async fn http_request_with_max_response_size(
    method: Method,
    url: &str,
    headers: &HashMap<String, String>,
    body: Vec<u8>,
    max_response_size: usize,
) -> Result<(StatusCode, HeaderMap, Vec<u8>)> {
    // Parse and check URI
    let uri = url.parse::<Uri>().context("Failed to parse URL")?;
    let scheme = uri.scheme().context("URL has no scheme")?;
    ensure!(
        *scheme == Scheme::HTTP || *scheme == Scheme::HTTPS,
        "Only plain HTTP or HTTPS is supported"
    );

    // Get the host and the port
    let host = uri.host().context("URL has no host")?.to_string();
    let port = if let Some(port) = uri.port_u16() {
        port
    } else if *scheme == Scheme::HTTPS {
        443 // HTTPS
    } else {
        80 // HTTP
    };
    let host_header = if uri.port_u16().is_some() {
        format!("{host}:{port}")
    } else {
        host.clone()
    };

    // Open a TCP or TLS connection to the remote host
    let stream = timeout(
        TIMEOUT,
        create_stream(&host, port, *scheme == Scheme::HTTPS),
    )
    .await
    .context("Timeout while connecting")?
    .context("Failed to create stream")?;

    // Create the Hyper client
    let io = TokioIo::new(stream);
    let (mut sender, conn) = http1::handshake(io)
        .await
        .context("Failed to create HTTP handshake")?;

    // Spawn a task to drive the HTTP state
    tokio::task::spawn(async move {
        if let Err(err) = conn.await {
            error!("Connection failed: {err:?}");
        }
    });

    // Create HTTP request builder.
    // The full URI is only allowed for requests to proxies, servers expect path and query!
    let path = uri.path_and_query().map_or("/", |path| path.as_str());
    let mut req_builder = Request::builder()
        .uri(path)
        .method(method)
        .header(hyper::header::HOST, host_header);

    // Append any custom headers
    for (key, val) in headers {
        req_builder = req_builder.header(key, val);
    }

    // Prepare request body
    let body = Full::new(Bytes::from_owner(body));

    // Finish building and send request
    let req = req_builder
        .body(body)
        .context("Failed to create HTTP request")?;
    let mut res = timeout(TIMEOUT, sender.send_request(req))
        .await
        .context("Timeout while waiting for HTTP response")?
        .context("Failed to send HTTP request")?;

    // Get response status and headers
    let status = res.status();
    let headers = res.headers().clone();

    // Get response body piece by piece
    let mut body = Vec::new();
    while let Some(next) = timeout(TIMEOUT, res.frame())
        .await
        .context("Timeout while receiving HTTP response body")?
    {
        let frame = next.context("Failed to receive next HTTP response chunk")?;
        if let Some(chunk) = frame.data_ref() {
            body.extend_from_slice(chunk);
        }
        if body.len() > max_response_size {
            bail!("HTTP response too big");
        }
    }

    Ok((status, headers, body))
}

pub fn create_tls_client_config(root_cert_store: RootCertStore) -> Result<ClientConfig> {
    let config = ClientConfig::builder_with_provider(Arc::new(default_provider()))
        .with_safe_default_protocol_versions()
        .context("Failed to select TLS protocol versions")?
        .with_root_certificates(root_cert_store)
        .with_no_client_auth();
    Ok(config)
}

async fn create_stream(
    host: &str,
    port: u16,
    tls: bool,
) -> Result<Either<TcpStream, TlsStream<TcpStream>>> {
    // Open a TCP connection to the remote host
    let address = format!("{host}:{port}");
    let tcp_stream = TcpStream::connect(&address)
        .await
        .context(format!("Failed to connect TCP stream at {address}"))?;

    // Early out in case of TCP without TLS
    if !tls {
        return Ok(Either::Left(tcp_stream));
    }

    // Create a TLS stream for HTTPS
    let cert_iter = webpki_roots::TLS_SERVER_ROOTS.iter().cloned();
    let root_cert_store = RootCertStore::from_iter(cert_iter);
    let client_config = create_tls_client_config(root_cert_store)?;
    let connector = TlsConnector::from(Arc::new(client_config));
    let dns_name =
        ServerName::try_from(host.to_string()).context("Failed to get DNS name from host")?;
    let tls_stream = connector
        .connect(dns_name, tcp_stream)
        .await
        .context("Failed to create TLS stream")?;
    Ok(Either::Right(tls_stream))
}
