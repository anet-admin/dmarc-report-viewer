use crate::config::Configuration;
use crate::http_client::http_request_with_max_response_size;
use anyhow::{Context, Result, bail, ensure};
use axum::Extension;
use axum::body::Body;
use axum::extract::{Query, Request, State};
use axum::http::header::{COOKIE, LOCATION, SET_COOKIE};
use axum::http::{StatusCode, header};
use axum::middleware::Next;
use axum::response::{Html, IntoResponse, Response};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::Utc;
use hmac::{Hmac, KeyInit, Mac};
use hyper::Method;
use jsonwebtoken::{Algorithm, DecodingKey, Validation, decode, decode_header};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use urlencoding::encode;

const SESSION_COOKIE: &str = "dmarc_entra_session";
const PENDING_COOKIE: &str = "dmarc_entra_pending";
const SESSION_TTL_SECONDS: i64 = 8 * 60 * 60;
const PENDING_TTL_SECONDS: i64 = 10 * 60;
const MAX_AUTH_RESPONSE_SIZE: usize = 1024 * 1024;

type HmacSha256 = Hmac<Sha256>;

pub async fn entra_auth_middleware(
    State(config): State<Configuration>,
    request: Request,
    next: Next,
) -> Response {
    if session_from_request(&config, &request).is_ok() {
        return next.run(request).await;
    }

    let original_uri = request
        .uri()
        .path_and_query()
        .map(|path| path.as_str())
        .unwrap_or("/");
    redirect_response(
        &format!("/auth/login?return_to={}", encode(original_uri)),
        None,
    )
}

pub async fn login(
    Extension(config): Extension<Configuration>,
    Query(params): Query<HashMap<String, String>>,
) -> Response {
    match build_login_response(&config, params.get("return_to").map(String::as_str)).await {
        Ok(response) => response,
        Err(err) => error_page(
            StatusCode::INTERNAL_SERVER_ERROR,
            "Unable to start Entra sign-in",
            &err,
        ),
    }
}

pub async fn callback(
    Extension(config): Extension<Configuration>,
    headers: header::HeaderMap,
    Query(params): Query<AuthCallbackQuery>,
) -> Response {
    match handle_callback(&config, &headers, params).await {
        Ok(response) => response,
        Err(err) => {
            let mut response = error_page(
                StatusCode::UNAUTHORIZED,
                "Entra sign-in was not accepted",
                &err,
            );
            if let Ok(value) = header::HeaderValue::from_str(&expire_cookie_header(
                PENDING_COOKIE,
                cookie_secure(&config),
            )) {
                response.headers_mut().append(SET_COOKIE, value);
            }
            response
        }
    }
}

pub async fn logout(Extension(config): Extension<Configuration>) -> Response {
    let logout_url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/logout?post_logout_redirect_uri={}",
        encode(config.entra_tenant_id.as_deref().unwrap_or("common")),
        encode("/")
    );
    redirect_response(
        &logout_url,
        Some(expire_cookie_header(SESSION_COOKIE, cookie_secure(&config))),
    )
}

async fn build_login_response(config: &Configuration, return_to: Option<&str>) -> Result<Response> {
    let tenant_id = required(config.entra_tenant_id.as_deref(), "ENTRA_TENANT_ID")?;
    let client_id = required(config.entra_client_id.as_deref(), "ENTRA_CLIENT_ID")?;
    let redirect_uri = required(config.entra_redirect_uri.as_deref(), "ENTRA_REDIRECT_URI")?;

    let state = random_token();
    let nonce = random_token();
    let code_verifier = random_token();
    let code_challenge = pkce_challenge(&code_verifier);
    let return_to = sanitize_return_to(return_to.unwrap_or("/"));
    let pending = PendingLogin {
        state: state.clone(),
        nonce: nonce.clone(),
        code_verifier,
        return_to,
        exp: now() + PENDING_TTL_SECONDS,
    };
    let pending_cookie =
        signed_cookie(config, PENDING_COOKIE, &pending, PENDING_TTL_SECONDS, true)?;
    let auth_url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/authorize\
         ?client_id={}&response_type=code&redirect_uri={}&response_mode=query\
         &scope={}&state={}&nonce={}&code_challenge={}&code_challenge_method=S256",
        encode(tenant_id),
        encode(client_id),
        encode(redirect_uri),
        encode("openid profile email"),
        encode(&state),
        encode(&nonce),
        encode(&code_challenge),
    );

    Ok(redirect_response(&auth_url, Some(pending_cookie)))
}

async fn handle_callback(
    config: &Configuration,
    headers: &header::HeaderMap,
    params: AuthCallbackQuery,
) -> Result<Response> {
    if let Some(error) = params.error {
        bail!(
            "{}: {}",
            error,
            params.error_description.unwrap_or_default()
        );
    }
    let code = params.code.context("Missing authorization code")?;
    let state = params.state.context("Missing authorization state")?;
    let pending: PendingLogin = verify_cookie(config, headers, PENDING_COOKIE)
        .context("Missing or invalid pending Entra sign-in cookie")?;
    ensure!(pending.exp >= now(), "Pending Entra sign-in expired");
    ensure!(pending.state == state, "Entra sign-in state mismatch");

    let token_response = exchange_code(config, &code, &pending.code_verifier).await?;
    let tenant_id = required(config.entra_tenant_id.as_deref(), "ENTRA_TENANT_ID")?;
    let jwks = get_jwks(tenant_id).await?;
    let claims = validate_id_token(config, &token_response.id_token, &pending.nonce, &jwks)?;
    ensure_required_roles(config, claims.roles.as_deref())?;

    let session = AuthSession {
        sub: claims.sub,
        oid: claims.oid,
        name: claims.name,
        preferred_username: claims.preferred_username,
        roles: claims.roles.unwrap_or_default(),
        exp: now() + SESSION_TTL_SECONDS,
    };
    let session_cookie =
        signed_cookie(config, SESSION_COOKIE, &session, SESSION_TTL_SECONDS, true)?;
    let clear_pending = expire_cookie_header(PENDING_COOKIE, cookie_secure(config));
    let location = sanitize_return_to(&pending.return_to);

    Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, location)
        .header(SET_COOKIE, session_cookie)
        .header(SET_COOKIE, clear_pending)
        .body(Body::empty())
        .context("Failed to create Entra callback redirect")
}

async fn exchange_code(
    config: &Configuration,
    code: &str,
    code_verifier: &str,
) -> Result<TokenResponse> {
    let tenant_id = required(config.entra_tenant_id.as_deref(), "ENTRA_TENANT_ID")?;
    let client_id = required(config.entra_client_id.as_deref(), "ENTRA_CLIENT_ID")?;
    let client_secret = required(config.entra_client_secret.as_deref(), "ENTRA_CLIENT_SECRET")?;
    let redirect_uri = required(config.entra_redirect_uri.as_deref(), "ENTRA_REDIRECT_URI")?;
    let url = format!(
        "https://login.microsoftonline.com/{}/oauth2/v2.0/token",
        encode(tenant_id)
    );
    let body = format!(
        "client_id={}&scope={}&code={}&redirect_uri={}&grant_type=authorization_code&client_secret={}&code_verifier={}",
        encode(client_id),
        encode("openid profile email"),
        encode(code),
        encode(redirect_uri),
        encode(client_secret),
        encode(code_verifier),
    );
    let mut headers = HashMap::new();
    headers.insert(
        String::from("content-type"),
        String::from("application/x-www-form-urlencoded"),
    );
    let (status, _, body) = http_request_with_max_response_size(
        Method::POST,
        &url,
        &headers,
        body.into_bytes(),
        MAX_AUTH_RESPONSE_SIZE,
    )
    .await
    .context("Failed to exchange Entra authorization code")?;
    if !status.is_success() {
        if let Ok(error) = serde_json::from_slice::<TokenErrorResponse>(&body) {
            if error.error == "invalid_grant" {
                bail!(
                    "Entra rejected the authorization code because it was already used or expired. Start a fresh sign-in from /auth/login."
                );
            }
            bail!(
                "Entra token endpoint returned {status}: {}",
                error
                    .error_description
                    .unwrap_or_else(|| error.error.to_string())
            );
        } else {
            bail!(
                "Entra token endpoint returned {status}: {}",
                String::from_utf8_lossy(&body)
            );
        }
    }
    serde_json::from_slice(&body).context("Failed to parse Entra token response")
}

fn validate_id_token(
    config: &Configuration,
    id_token: &str,
    expected_nonce: &str,
    jwks: &Jwks,
) -> Result<IdTokenClaims> {
    let tenant_id = required(config.entra_tenant_id.as_deref(), "ENTRA_TENANT_ID")?;
    let client_id = required(config.entra_client_id.as_deref(), "ENTRA_CLIENT_ID")?;
    let allowed_tenant_id = config
        .entra_allowed_tenant_id
        .as_deref()
        .unwrap_or(tenant_id);
    let header = decode_header(id_token).context("Failed to decode Entra ID token header")?;
    ensure!(
        header.alg == Algorithm::RS256,
        "Entra ID token used an unexpected signing algorithm"
    );
    let kid = header.kid.context("Entra ID token is missing key ID")?;
    let jwk = jwks
        .keys
        .iter()
        .find(|key| key.kid == kid)
        .context("Unable to find matching Entra signing key")?;
    let decoding_key = DecodingKey::from_rsa_components(&jwk.n, &jwk.e)
        .context("Failed to create Entra token decoding key")?;
    let issuer = format!("https://login.microsoftonline.com/{tenant_id}/v2.0");
    let mut validation = Validation::new(Algorithm::RS256);
    validation.set_audience(&[client_id]);
    validation.set_issuer(&[issuer]);
    let token = decode::<IdTokenClaims>(id_token, &decoding_key, &validation)
        .context("Failed to validate Entra ID token")?;
    ensure!(token.claims.nonce == expected_nonce, "Entra nonce mismatch");
    ensure!(
        token.claims.tid == allowed_tenant_id,
        "Entra ID token tenant is not allowed"
    );
    Ok(token.claims)
}

async fn get_jwks(tenant_id: &str) -> Result<Jwks> {
    let url = format!(
        "https://login.microsoftonline.com/{}/discovery/v2.0/keys",
        encode(tenant_id)
    );
    let headers = HashMap::new();
    let (status, _, body) = http_request_with_max_response_size(
        Method::GET,
        &url,
        &headers,
        Vec::new(),
        MAX_AUTH_RESPONSE_SIZE,
    )
    .await
    .context("Failed to request Entra JWKS")?;
    if !status.is_success() {
        bail!(
            "Entra JWKS endpoint returned {status}: {}",
            String::from_utf8_lossy(&body)
        );
    }
    serde_json::from_slice(&body).context("Failed to parse Entra JWKS")
}

fn ensure_required_roles(config: &Configuration, roles: Option<&[String]>) -> Result<()> {
    let Some(required_roles) = &config.entra_required_roles else {
        return Ok(());
    };
    let required_roles: Vec<&str> = required_roles
        .split(',')
        .map(str::trim)
        .filter(|role| !role.is_empty())
        .collect();
    if required_roles.is_empty() {
        return Ok(());
    }
    let roles = roles.unwrap_or_default();
    let found = required_roles
        .iter()
        .any(|required| roles.iter().any(|role| role == required));
    ensure!(found, "Signed-in user is missing a required app role");
    Ok(())
}

fn session_from_request(config: &Configuration, request: &Request) -> Result<AuthSession> {
    let session: AuthSession = verify_cookie(config, request.headers(), SESSION_COOKIE)?;
    ensure!(session.exp >= now(), "Entra session expired");
    Ok(session)
}

fn verify_cookie<T: for<'de> Deserialize<'de>>(
    config: &Configuration,
    headers: &header::HeaderMap,
    name: &str,
) -> Result<T> {
    let cookie = get_cookie(headers, name).context("Cookie not found")?;
    let (payload, signature) = cookie
        .split_once('.')
        .context("Signed cookie has invalid format")?;
    let signature = URL_SAFE_NO_PAD
        .decode(signature)
        .context("Failed to decode cookie signature")?;
    create_mac(config, payload)?
        .verify_slice(&signature) // Constant time comparison
        .context("Signed cookie signature mismatch")?;
    let data = URL_SAFE_NO_PAD
        .decode(payload)
        .context("Failed to decode signed cookie payload")?;
    serde_json::from_slice(&data).context("Failed to parse signed cookie payload")
}

fn signed_cookie<T: Serialize>(
    config: &Configuration,
    name: &str,
    value: &T,
    max_age: i64,
    http_only: bool,
) -> Result<String> {
    let payload = URL_SAFE_NO_PAD.encode(serde_json::to_vec(value)?);
    let signature = sign(config, &payload)?;
    Ok(cookie_header(
        name,
        &format!("{payload}.{signature}"),
        max_age,
        http_only,
        cookie_secure(config),
    ))
}

fn sign(config: &Configuration, payload: &str) -> Result<String> {
    let mac = create_mac(config, payload)?;
    Ok(URL_SAFE_NO_PAD.encode(mac.finalize().into_bytes()))
}

fn create_mac(config: &Configuration, payload: &str) -> Result<HmacSha256> {
    let secret = required(
        config.entra_session_secret.as_deref(),
        "ENTRA_SESSION_SECRET",
    )?;
    let mut mac =
        HmacSha256::new_from_slice(secret.as_bytes()).context("Failed to create HMAC signer")?;
    mac.update(payload.as_bytes());
    Ok(mac)
}

fn get_cookie(headers: &header::HeaderMap, name: &str) -> Option<String> {
    // HTTP/2 clients are allowed to split cookies into multiple headers
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|header| header.to_str().ok())
        .flat_map(|cookies| cookies.split(';'))
        .filter_map(|part| part.trim().split_once('='))
        .find(|(cookie_name, _)| *cookie_name == name)
        .map(|(_, value)| value.to_string())
}

fn cookie_header(name: &str, value: &str, max_age: i64, http_only: bool, secure: bool) -> String {
    let mut cookie = format!("{name}={value}; Path=/; Max-Age={max_age}; SameSite=Lax");
    if http_only {
        cookie.push_str("; HttpOnly");
    }
    if secure {
        cookie.push_str("; Secure");
    }
    cookie
}

fn expire_cookie_header(name: &str, secure: bool) -> String {
    cookie_header(name, "", 0, true, secure)
}

fn cookie_secure(config: &Configuration) -> bool {
    config
        .entra_redirect_uri
        .as_deref()
        .is_some_and(|uri| uri.starts_with("https://"))
}

fn redirect_response(location: &str, cookie: Option<String>) -> Response {
    let mut builder = Response::builder()
        .status(StatusCode::SEE_OTHER)
        .header(LOCATION, location);
    if let Some(cookie) = cookie {
        builder = builder.header(SET_COOKIE, cookie);
    }
    builder
        .body(Body::empty())
        .expect("Failed to create redirect response")
}

fn error_page(status: StatusCode, title: &str, err: &anyhow::Error) -> Response {
    (
        status,
        Html(format!(
            "<!doctype html><html><head><title>{title}</title></head>\
             <body><h1>{title}</h1><p>{}</p><p><a href=\"/auth/login\">Try again</a></p></body></html>",
            escape_html(&err.to_string())
        )),
    )
        .into_response()
}

/// Error details can contain values from the request and must never be interpreted as HTML
fn escape_html(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn random_token() -> String {
    URL_SAFE_NO_PAD.encode(rand::random::<[u8; 32]>())
}

fn pkce_challenge(code_verifier: &str) -> String {
    let hash = Sha256::digest(code_verifier.as_bytes());
    URL_SAFE_NO_PAD.encode(hash)
}

fn now() -> i64 {
    Utc::now().timestamp()
}

fn required<'a>(value: Option<&'a str>, name: &str) -> Result<&'a str> {
    value
        .filter(|value| !value.is_empty())
        .with_context(|| format!("{name} is required"))
}

/// Only allows local paths to avoid open redirects.
/// Browsers treat backslashes like slashes and ignore some control characters!
fn sanitize_return_to(value: &str) -> String {
    if value.starts_with('/')
        && !value.starts_with("//")
        && !value.contains(|c: char| c == '\\' || c.is_control())
    {
        value.to_string()
    } else {
        String::from("/")
    }
}

#[derive(Deserialize)]
pub struct AuthCallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Serialize, Deserialize)]
struct PendingLogin {
    state: String,
    nonce: String,
    code_verifier: String,
    return_to: String,
    exp: i64,
}

#[derive(Serialize, Deserialize)]
struct AuthSession {
    sub: String,
    oid: Option<String>,
    name: Option<String>,
    preferred_username: Option<String>,
    roles: Vec<String>,
    exp: i64,
}

#[derive(Deserialize)]
struct TokenResponse {
    id_token: String,
}

#[derive(Deserialize)]
struct TokenErrorResponse {
    error: String,
    error_description: Option<String>,
}

#[derive(Deserialize)]
struct Jwks {
    keys: Vec<Jwk>,
}

#[derive(Deserialize)]
struct Jwk {
    kid: String,
    n: String,
    e: String,
}

#[allow(dead_code)]
#[derive(Deserialize, Clone)]
struct IdTokenClaims {
    aud: String,
    iss: String,
    exp: usize,
    sub: String,
    tid: String,
    nonce: String,
    oid: Option<String>,
    name: Option<String>,
    preferred_username: Option<String>,
    roles: Option<Vec<String>>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use clap::Parser;

    fn config() -> Configuration {
        Configuration::try_parse_from([
            "app",
            "--entra-session-secret=0123456789abcdef0123456789abcdef",
            "--entra-tenant-id=tenant",
            "--entra-client-id=client",
        ])
        .unwrap()
    }

    #[test]
    fn return_to() {
        assert_eq!(sanitize_return_to("/"), "/");
        assert_eq!(sanitize_return_to("/mails?a=b"), "/mails?a=b");
        assert_eq!(sanitize_return_to("https://evil.com"), "/");
        assert_eq!(sanitize_return_to("//evil.com"), "/");
        assert_eq!(sanitize_return_to("/\\evil.com"), "/");
        assert_eq!(sanitize_return_to("/\t/evil.com"), "/");
    }

    #[test]
    fn html_escaping() {
        assert_eq!(
            escape_html("<a href=\"x\">&'</a>"),
            "&lt;a href=&quot;x&quot;&gt;&amp;&#39;&lt;/a&gt;"
        );
    }

    #[test]
    fn cookie_lookup() {
        let mut headers = header::HeaderMap::new();
        assert_eq!(get_cookie(&headers, "b"), None);
        headers.append(COOKIE, "invalid; a=1".parse().unwrap());
        headers.append(COOKIE, "b=2; c=3=4".parse().unwrap());
        assert_eq!(get_cookie(&headers, "a").as_deref(), Some("1"));
        assert_eq!(get_cookie(&headers, "b").as_deref(), Some("2"));
        assert_eq!(get_cookie(&headers, "c").as_deref(), Some("3=4"));
        assert_eq!(get_cookie(&headers, "d"), None);
    }

    #[test]
    fn signed_cookie_roundtrip() {
        let config = config();
        let cookie = signed_cookie(&config, "test", &"value", 60, true).unwrap();
        let cookie = cookie.split(';').next().unwrap();

        let mut headers = header::HeaderMap::new();
        headers.insert(COOKIE, cookie.parse().unwrap());
        let value: String = verify_cookie(&config, &headers, "test").unwrap();
        assert_eq!(value, "value");

        // Payload does not match the signature
        let forged = cookie.replacen("test=", "test=A", 1);
        headers.insert(COOKIE, forged.parse().unwrap());
        assert!(verify_cookie::<String>(&config, &headers, "test").is_err());

        // Missing signature
        let unsigned = format!("{}.", cookie.split_once('.').unwrap().0);
        headers.insert(COOKIE, unsigned.parse().unwrap());
        assert!(verify_cookie::<String>(&config, &headers, "test").is_err());
    }

    #[test]
    fn id_token() {
        // Token was signed with a throwaway key and expires in the year 2100
        let token = include_str!("../testdata/entra/id-token.jwt").trim();
        let jwks = include_str!("../testdata/entra/jwks.json");
        let jwks: Jwks = serde_json::from_str(jwks).unwrap();
        let mut config = config();

        let claims = validate_id_token(&config, token, "nonce", &jwks).unwrap();
        assert_eq!(claims.sub, "user");

        // Wrong nonce
        assert!(validate_id_token(&config, token, "other", &jwks).is_err());

        // Manipulated payload
        let forged = token.replacen(".eyJ", ".eyK", 1);
        assert!(validate_id_token(&config, &forged, "nonce", &jwks).is_err());

        // Manipulated signature
        let (content, signature) = token.rsplit_once('.').unwrap();
        let forged = format!("{content}.AAAA{}", &signature[4..]);
        assert!(validate_id_token(&config, &forged, "nonce", &jwks).is_err());

        // Wrong tenant
        config.entra_allowed_tenant_id = Some(String::from("other"));
        assert!(validate_id_token(&config, token, "nonce", &jwks).is_err());

        // Wrong audience
        config.entra_allowed_tenant_id = None;
        config.entra_client_id = Some(String::from("other"));
        assert!(validate_id_token(&config, token, "nonce", &jwks).is_err());
    }
}
