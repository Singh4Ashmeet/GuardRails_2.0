use axum::{
    extract::{Json, State},
    http::{
        header::{AUTHORIZATION, CONTENT_TYPE},
        HeaderMap, HeaderName, HeaderValue, StatusCode,
    },
    response::{IntoResponse, Response},
    routing::{get, post},
    Router,
};
use base64::{engine::general_purpose::URL_SAFE_NO_PAD, Engine as _};
use guardaxis_core::{GuardAxisCore, KeyState, PolicyBundle, TrustedKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::{
    collections::BTreeMap,
    env,
    net::SocketAddr,
    sync::{
        atomic::{AtomicU64, Ordering},
        Arc, Mutex,
    },
    time::{Duration, SystemTime},
};
use subtle::ConstantTimeEq;
use tokio::net::TcpListener;
use tower_http::{limit::RequestBodyLimitLayer, timeout::TimeoutLayer};

const MAX_REQUEST_BYTES: usize = 64 * 1024;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
const DEFAULT_REVOCATION_MAX_AGE: Duration = Duration::from_secs(300);
const DEFAULT_RATE_LIMIT: u64 = 1_000;
const RATE_WINDOW: Duration = Duration::from_secs(60);
static NEXT_REQUEST_ID: AtomicU64 = AtomicU64::new(1);

#[derive(Clone)]
struct AppState {
    core: Arc<Mutex<GuardAxisCore>>,
    bearer_token: Arc<str>,
    tenant_id: Arc<str>,
    application_id: Arc<str>,
    revocation: Arc<RevocationState>,
    rate_limiter: Arc<LocalRateLimiter>,
}

#[derive(Clone)]
struct RevocationState {
    loaded_at: SystemTime,
    max_age: Duration,
}

impl RevocationState {
    fn is_fresh_at(&self, now: SystemTime) -> bool {
        now.duration_since(self.loaded_at)
            .map(|age| age <= self.max_age)
            .unwrap_or(false)
    }
}

struct LocalRateLimiter {
    limit: u64,
    window_started: Mutex<(SystemTime, u64)>,
}

impl LocalRateLimiter {
    fn new(limit: u64) -> Self {
        Self {
            limit,
            window_started: Mutex::new((SystemTime::now(), 0)),
        }
    }

    fn allow(&self, now: SystemTime) -> bool {
        let Ok(mut state) = self.window_started.lock() else {
            return false;
        };
        if now
            .duration_since(state.0)
            .map(|age| age >= RATE_WINDOW)
            .unwrap_or(true)
        {
            state.0 = now;
            state.1 = 0;
        }
        if state.1 >= self.limit {
            return false;
        }
        state.1 += 1;
        true
    }
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "snake_case")]
struct InspectRequest {
    kind: String,
    message: Option<String>,
    tool_name: Option<String>,
    arguments: Option<Value>,
}

#[derive(Debug, Deserialize)]
struct PolicyActivateRequest {
    bundle: Value,
}

#[derive(Debug, Serialize)]
struct HealthResponse {
    status: &'static str,
    version: &'static str,
    enforcement_ready: bool,
    policy_version: u64,
    policy_digest: String,
}

#[derive(Debug, Serialize)]
struct ReadinessResponse {
    status: &'static str,
    ready: bool,
    version: &'static str,
    policy_version: u64,
    policy_digest: String,
    trusted_key_count: usize,
    active_policy: bool,
    revocation_state: &'static str,
    revocation_scope: &'static str,
    evaluator: &'static str,
    checks: BTreeMap<&'static str, &'static str>,
}

#[derive(Debug)]
struct ReadinessReport {
    response: ReadinessResponse,
}

impl ReadinessReport {
    fn ready(&self) -> bool {
        self.response.ready
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    let bind = env::var("GUARDAXIS_PROXY_BIND").unwrap_or_else(|_| "127.0.0.1:8787".to_string());
    let token = env::var("GUARDAXIS_PROXY_TOKEN")
        .map_err(|_| "GUARDAXIS_PROXY_TOKEN is required; the proxy never starts unauthenticated")?;
    if token.trim().is_empty() {
        return Err("GUARDAXIS_PROXY_TOKEN must not be empty".into());
    }
    let address: SocketAddr = bind.parse()?;
    if !address.ip().is_loopback() {
        return Err("the initial proxy transport is loopback-only; configure a separately reviewed remote transport before exposing it".into());
    }
    let tenant_id: Arc<str> =
        Arc::from(env::var("GUARDAXIS_TENANT_ID").unwrap_or_else(|_| "local".to_string()));
    let application_id: Arc<str> = Arc::from(
        env::var("GUARDAXIS_APPLICATION_ID").unwrap_or_else(|_| "guardaxis-proxy".to_string()),
    );
    let mut core = GuardAxisCore::new(tenant_id.as_ref(), application_id.as_ref());
    configure_trusted_keys(&mut core)?;
    let state = AppState {
        core: Arc::new(Mutex::new(core)),
        bearer_token: Arc::from(token),
        tenant_id,
        application_id,
        revocation: Arc::new(RevocationState {
            loaded_at: SystemTime::now(),
            max_age: configured_duration(
                "GUARDAXIS_PROXY_REVOCATION_MAX_AGE_SECONDS",
                DEFAULT_REVOCATION_MAX_AGE,
            )?,
        }),
        rate_limiter: Arc::new(LocalRateLimiter::new(configured_rate_limit()?)),
    };
    let app = build_app(state);
    let listener = TcpListener::bind(address).await?;
    eprintln!("GuardAxis proxy listening on http://{address} (loopback only)");
    axum::serve(listener, app)
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    Ok(())
}

fn build_app(state: AppState) -> Router {
    Router::new()
        .route("/health", get(liveness))
        .route("/health/ready", get(readiness))
        .route("/v1/inspect", post(inspect))
        .route("/v1/policy/activate", post(activate_failure_policy))
        .route(
            "/v1/application-policy/activate",
            post(activate_application_policy),
        )
        .layer(RequestBodyLimitLayer::new(MAX_REQUEST_BYTES))
        .layer(TimeoutLayer::with_status_code(
            StatusCode::REQUEST_TIMEOUT,
            REQUEST_TIMEOUT,
        ))
        .with_state(state)
}

async fn shutdown_signal() {
    let _ = tokio::signal::ctrl_c().await;
}

async fn liveness(State(state): State<AppState>) -> impl IntoResponse {
    let report = readiness_report(&state, SystemTime::now());
    Json(HealthResponse {
        status: "alive",
        version: report.response.version,
        enforcement_ready: report.ready(),
        policy_version: report.response.policy_version,
        policy_digest: report.response.policy_digest,
    })
}

async fn readiness(State(state): State<AppState>) -> impl IntoResponse {
    let report = readiness_report(&state, SystemTime::now());
    let status = if report.ready() {
        StatusCode::OK
    } else {
        StatusCode::SERVICE_UNAVAILABLE
    };
    (status, Json(report.response))
}

async fn inspect(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<InspectRequest>,
) -> Response {
    let request_id = request_id(&headers);
    if !authorized(&headers, &state.bearer_token) {
        return response_with_id(
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
            &request_id,
        );
    }
    if !state.rate_limiter.allow(SystemTime::now()) {
        return response_with_id(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate_limited"}),
            &request_id,
        );
    }
    let report = readiness_report(&state, SystemTime::now());
    if !report.ready() {
        return response_with_id(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "enforcement_not_ready", "status": report.response.status}),
            &request_id,
        );
    }
    let Ok(core) = state.core.lock() else {
        return response_with_id(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "enforcement_unavailable"}),
            &request_id,
        );
    };
    let decision = match request.kind.as_str() {
        "input" => request
            .message
            .as_deref()
            .map(|message| core.inspect_input(message))
            .ok_or("message is required"),
        "output" => request
            .message
            .as_deref()
            .map(|message| core.inspect_output(message))
            .ok_or("message is required"),
        "tool" => match (request.tool_name.as_deref(), request.arguments.as_ref()) {
            (Some(name), Some(arguments)) => Ok(core.inspect_tool_call(name, arguments)),
            _ => Err("tool_name and arguments are required"),
        },
        _ => Err("kind must be input, output, or tool"),
    };
    match decision {
        Ok(decision) => {
            let mut body = serde_json::to_value(decision)
                .unwrap_or_else(|_| json!({"error": "decision_serialization_failed"}));
            if let Some(object) = body.as_object_mut() {
                object.insert("request_id".into(), Value::String(request_id.clone()));
                object.insert(
                    "tenant_id".into(),
                    Value::String(state.tenant_id.to_string()),
                );
                object.insert(
                    "application_id".into(),
                    Value::String(state.application_id.to_string()),
                );
                object.insert(
                    "evaluator".into(),
                    Value::String("rust_core_proxy_v1".into()),
                );
                object.insert(
                    "parity_contract".into(),
                    Value::String("proxy_low_level_core_only".into()),
                );
            }
            response_with_id(StatusCode::OK, body, &request_id)
        }
        Err(error) => response_with_id(
            StatusCode::BAD_REQUEST,
            json!({"error": error}),
            &request_id,
        ),
    }
}

async fn activate_failure_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PolicyActivateRequest>,
) -> Response {
    let request_id = request_id(&headers);
    if !authorized(&headers, &state.bearer_token) {
        return response_with_id(
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
            &request_id,
        );
    }
    if !state.rate_limiter.allow(SystemTime::now()) {
        return response_with_id(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate_limited"}),
            &request_id,
        );
    }
    let Ok(raw) = serde_json::to_string(&request.bundle) else {
        return response_with_id(
            StatusCode::BAD_REQUEST,
            json!({"error": "invalid_policy_json"}),
            &request_id,
        );
    };
    let Ok(mut core) = state.core.lock() else {
        return response_with_id(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "enforcement_unavailable"}),
            &request_id,
        );
    };
    match core.activate_failure_policy_json(&raw, time::OffsetDateTime::now_utc()) {
        Ok(digest) => response_with_id(
            StatusCode::OK,
            json!({"activated": true, "policy_version": core.active_policy_version(), "canonical_sha256": digest}),
            &request_id,
        ),
        Err(_) => response_with_id(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"activated": false, "error": "policy_activation_rejected"}),
            &request_id,
        ),
    }
}

async fn activate_application_policy(
    State(state): State<AppState>,
    headers: HeaderMap,
    Json(request): Json<PolicyActivateRequest>,
) -> Response {
    let request_id = request_id(&headers);
    if !authorized(&headers, &state.bearer_token) {
        return response_with_id(
            StatusCode::UNAUTHORIZED,
            json!({"error": "unauthorized"}),
            &request_id,
        );
    }
    if !state.rate_limiter.allow(SystemTime::now()) {
        return response_with_id(
            StatusCode::TOO_MANY_REQUESTS,
            json!({"error": "rate_limited"}),
            &request_id,
        );
    }
    let Ok(bundle) = serde_json::from_value::<PolicyBundle>(request.bundle) else {
        return response_with_id(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"activated": false, "error": "policy_activation_rejected"}),
            &request_id,
        );
    };
    let Ok(mut core) = state.core.lock() else {
        return response_with_id(
            StatusCode::SERVICE_UNAVAILABLE,
            json!({"error": "enforcement_unavailable"}),
            &request_id,
        );
    };
    match core.activate_signed_bundle(bundle) {
        Ok(digest) => response_with_id(
            StatusCode::OK,
            json!({"activated": true, "policy_version": core.active_policy_version(), "canonical_sha256": digest}),
            &request_id,
        ),
        Err(_) => response_with_id(
            StatusCode::UNPROCESSABLE_ENTITY,
            json!({"activated": false, "error": "policy_activation_rejected"}),
            &request_id,
        ),
    }
}

fn readiness_report(state: &AppState, now: SystemTime) -> ReadinessReport {
    let revocation_fresh = state.revocation.is_fresh_at(now);
    let Ok(core) = state.core.lock() else {
        return unavailable_report("evaluator_unavailable", revocation_fresh);
    };
    let trusted_key_count = core.trusted_key_count();
    let active_policy = core.active_policy_available();
    let active_policy_valid = core
        .validate_active_policy_at(time::OffsetDateTime::from(now))
        .is_ok();
    let ready = trusted_key_count > 0 && active_policy && active_policy_valid && revocation_fresh;
    let status = if ready {
        "ready"
    } else if !revocation_fresh && trusted_key_count > 0 && active_policy {
        "degraded"
    } else {
        "not_ready"
    };
    let mut checks = BTreeMap::new();
    checks.insert(
        "trusted_keys",
        if trusted_key_count > 0 {
            "ok"
        } else {
            "missing"
        },
    );
    checks.insert(
        "active_policy",
        if active_policy { "ok" } else { "missing" },
    );
    checks.insert(
        "active_policy_valid",
        if active_policy_valid { "ok" } else { "invalid" },
    );
    checks.insert(
        "revocation_state",
        if revocation_fresh { "fresh" } else { "stale" },
    );
    checks.insert("evaluator", "ok");
    ReadinessReport {
        response: ReadinessResponse {
            status,
            ready,
            version: core.core_version(),
            policy_version: core.active_policy_version(),
            policy_digest: core.active_policy_digest().to_string(),
            trusted_key_count,
            active_policy,
            revocation_state: if revocation_fresh { "fresh" } else { "stale" },
            revocation_scope: "process_local_startup_snapshot",
            evaluator: "rust_core_proxy_v1",
            checks,
        },
    }
}

fn unavailable_report(reason: &'static str, revocation_fresh: bool) -> ReadinessReport {
    let mut checks = BTreeMap::new();
    checks.insert("trusted_keys", "unknown");
    checks.insert("active_policy", "unknown");
    checks.insert("active_policy_valid", "unknown");
    checks.insert(
        "revocation_state",
        if revocation_fresh { "fresh" } else { "stale" },
    );
    checks.insert("evaluator", reason);
    ReadinessReport {
        response: ReadinessResponse {
            status: "not_ready",
            ready: false,
            version: guardaxis_core::CORE_VERSION,
            policy_version: 0,
            policy_digest: "".into(),
            trusted_key_count: 0,
            active_policy: false,
            revocation_state: if revocation_fresh { "fresh" } else { "stale" },
            revocation_scope: "process_local_startup_snapshot",
            evaluator: "rust_core_proxy_v1",
            checks,
        },
    }
}

fn authorized(headers: &HeaderMap, token: &str) -> bool {
    let mut values = headers.get_all(AUTHORIZATION).iter();
    let Some(value) = values.next() else {
        return false;
    };
    if values.next().is_some() {
        return false;
    }
    let Ok(value) = value.to_str() else {
        return false;
    };
    let Some((scheme, candidate)) = value.split_once(' ') else {
        return false;
    };
    if !scheme.eq_ignore_ascii_case("bearer") || candidate.is_empty() {
        return false;
    }
    candidate.as_bytes().ct_eq(token.as_bytes()).into()
}

fn request_id(headers: &HeaderMap) -> String {
    headers
        .get("x-request-id")
        .and_then(|value| value.to_str().ok())
        .filter(|value| {
            !value.is_empty()
                && value.len() <= 128
                && value.chars().all(|character| character.is_ascii_graphic())
        })
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("proxy-{}", NEXT_REQUEST_ID.fetch_add(1, Ordering::Relaxed)))
}

fn response_with_id(status: StatusCode, body: Value, request_id: &str) -> Response {
    let mut response = (status, Json(body)).into_response();
    response
        .headers_mut()
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    if let Ok(value) = HeaderValue::from_str(request_id) {
        response
            .headers_mut()
            .insert(HeaderName::from_static("x-request-id"), value);
    }
    response
}

fn configure_trusted_keys(core: &mut GuardAxisCore) -> Result<usize, Box<dyn std::error::Error>> {
    let revoked: std::collections::BTreeSet<String> = env::var("GUARDAXIS_REVOKED_POLICY_KEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
        .map(ToOwned::to_owned)
        .collect();
    let mut seen = std::collections::BTreeSet::new();
    let mut count = 0;
    for entry in env::var("GUARDAXIS_TRUSTED_POLICY_KEYS")
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|item| !item.is_empty())
    {
        let (raw_key_id, encoded) = entry
            .split_once('=')
            .ok_or("invalid GUARDAXIS_TRUSTED_POLICY_KEYS entry")?;
        let key_id = raw_key_id.trim();
        if key_id.is_empty() || encoded.trim().is_empty() {
            return Err("invalid trusted policy key configuration".into());
        }
        if !seen.insert(key_id.to_string()) {
            return Err("duplicate trusted policy key configuration".into());
        }
        let bytes = URL_SAFE_NO_PAD.decode(encoded.trim())?;
        let public_key: [u8; 32] = bytes
            .try_into()
            .map_err(|_| "trusted policy key must be 32 bytes")?;
        core.add_trusted_key(TrustedKey {
            key_id: key_id.to_string(),
            public_key,
            state: if revoked.contains(key_id) {
                KeyState::Revoked
            } else {
                KeyState::Active
            },
        });
        count += 1;
    }
    Ok(count)
}

fn configured_duration(
    name: &str,
    default: Duration,
) -> Result<Duration, Box<dyn std::error::Error>> {
    let Some(raw) = env::var(name).ok() else {
        return Ok(default);
    };
    let seconds: u64 = raw.parse().map_err(|_| format!("invalid {name}"))?;
    if seconds == 0 {
        return Err(format!("{name} must be greater than zero").into());
    }
    Ok(Duration::from_secs(seconds))
}

fn configured_rate_limit() -> Result<u64, Box<dyn std::error::Error>> {
    let Some(raw) = env::var("GUARDAXIS_PROXY_RATE_LIMIT_PER_MINUTE").ok() else {
        return Ok(DEFAULT_RATE_LIMIT);
    };
    let limit: u64 = raw
        .parse()
        .map_err(|_| "invalid GUARDAXIS_PROXY_RATE_LIMIT_PER_MINUTE")?;
    if limit == 0 {
        return Err("GUARDAXIS_PROXY_RATE_LIMIT_PER_MINUTE must be greater than zero".into());
    }
    Ok(limit)
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::{body::Body, http::Request};
    use ed25519_dalek::{Signer, SigningKey};
    use guardaxis_core::{DecisionAction, PolicyRule, RuleScope};
    use http_body_util::BodyExt;
    use std::panic::AssertUnwindSafe;
    use time::{format_description::well_known::Rfc3339, OffsetDateTime};
    use tower::ServiceExt;

    fn state() -> AppState {
        let mut core = GuardAxisCore::new("tenant-a", "app-a");
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        core.add_trusted_key(TrustedKey {
            key_id: "key-a".into(),
            public_key: signing.verifying_key().to_bytes(),
            state: KeyState::Active,
        });
        let mut bundle = PolicyBundle {
            bundle_id: "bundle-a".into(),
            policy_version: 1,
            tenant_id: "tenant-a".into(),
            application_id: "app-a".into(),
            expires_at: "2030-01-01T00:00:00Z".into(),
            key_id: "key-a".into(),
            rules: vec![PolicyRule {
                rule_id: "deny-secret".into(),
                scope: RuleScope::Input,
                action: DecisionAction::Deny,
                reason_code: "SECRET_REQUEST".into(),
                mandatory: true,
                priority: 1,
                contains: Some("secret".into()),
                tool_name: None,
                argument_key: None,
            }],
            signature: String::new(),
        };
        bundle.signature =
            URL_SAFE_NO_PAD.encode(signing.sign(&bundle.signing_bytes().unwrap()).to_bytes());
        core.activate_signed_bundle_at(
            bundle,
            OffsetDateTime::parse("2027-01-01T00:00:00Z", &Rfc3339).unwrap(),
        )
        .unwrap();
        AppState {
            core: Arc::new(Mutex::new(core)),
            bearer_token: Arc::from("test-token"),
            tenant_id: Arc::from("tenant-a"),
            application_id: Arc::from("app-a"),
            revocation: Arc::new(RevocationState {
                loaded_at: SystemTime::now(),
                max_age: Duration::from_secs(300),
            }),
            rate_limiter: Arc::new(LocalRateLimiter::new(100)),
        }
    }

    #[test]
    fn readiness_requires_trusted_keys_and_active_policy() {
        let state = state();
        assert!(readiness_report(&state, SystemTime::now()).ready());
        let empty = AppState {
            core: Arc::new(Mutex::new(GuardAxisCore::new("tenant-a", "app-a"))),
            ..state
        };
        let report = readiness_report(&empty, SystemTime::now());
        assert!(!report.ready());
        assert_eq!(report.response.status, "not_ready");
        assert_eq!(report.response.checks["trusted_keys"], "missing");
        assert_eq!(report.response.checks["active_policy"], "missing");
    }

    #[test]
    fn readiness_rejects_expiry_revocation_and_stale_state() {
        let state = state();
        let expired =
            readiness_report(&state, SystemTime::now() + Duration::from_secs(200_000_000));
        assert!(!expired.ready());
        assert_eq!(expired.response.checks["active_policy_valid"], "invalid");
        let revoked = state.clone();
        revoked.core.lock().unwrap().add_trusted_key(TrustedKey {
            key_id: "key-a".into(),
            public_key: [7u8; 32],
            state: KeyState::Revoked,
        });
        let revoked_report = readiness_report(&revoked, SystemTime::now());
        assert!(!revoked_report.ready());
        assert_eq!(
            revoked_report.response.checks["active_policy_valid"],
            "invalid"
        );
        let stale = AppState {
            revocation: Arc::new(RevocationState {
                loaded_at: SystemTime::now() - Duration::from_secs(301),
                max_age: Duration::from_secs(300),
            }),
            ..state
        };
        let stale_report = readiness_report(&stale, SystemTime::now());
        assert!(!stale_report.ready());
        assert_eq!(stale_report.response.status, "degraded");
        assert_eq!(stale_report.response.revocation_state, "stale");
    }

    #[test]
    fn bearer_auth_is_constant_time_and_rejects_spoofed_or_duplicate_headers() {
        let mut valid = HeaderMap::new();
        valid.insert(AUTHORIZATION, HeaderValue::from_static("bearer test-token"));
        assert!(authorized(&valid, "test-token"));
        valid.append(AUTHORIZATION, HeaderValue::from_static("Bearer test-token"));
        assert!(!authorized(&valid, "test-token"));
        let mut spoofed = HeaderMap::new();
        spoofed.insert(AUTHORIZATION, HeaderValue::from_static("Bearer wrong"));
        assert!(!authorized(&spoofed, "test-token"));
    }

    #[test]
    fn health_payload_never_contains_bearer_token() {
        let state = state();
        let live = serde_json::to_string(&HealthResponse {
            status: "alive",
            version: guardaxis_core::CORE_VERSION,
            enforcement_ready: true,
            policy_version: 1,
            policy_digest: "digest".into(),
        })
        .unwrap();
        let ready =
            serde_json::to_string(&readiness_report(&state, SystemTime::now()).response).unwrap();
        assert!(!live.contains("test-token"));
        assert!(!ready.contains("test-token"));
    }

    #[tokio::test]
    async fn unavailable_enforcement_never_returns_allow() {
        let state = AppState {
            core: Arc::new(Mutex::new(GuardAxisCore::new("tenant-a", "app-a"))),
            ..state()
        };
        let mut headers = HeaderMap::new();
        headers.insert(AUTHORIZATION, HeaderValue::from_static("Bearer test-token"));
        let response = inspect(
            State(state),
            headers,
            Json(InspectRequest {
                kind: "input".into(),
                message: Some("hello".into()),
                tool_name: None,
                arguments: None,
            }),
        )
        .await;
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[test]
    fn poisoned_evaluator_is_not_ready() {
        let state = state();
        let core = state.core.clone();
        let _ = std::panic::catch_unwind(AssertUnwindSafe(|| {
            let _guard = core.lock().unwrap();
            panic!("test poison");
        }));
        assert!(!readiness_report(&state, SystemTime::now()).ready());
    }

    #[test]
    fn request_ids_are_bounded_and_generated_when_invalid() {
        let mut headers = HeaderMap::new();
        headers.insert("x-request-id", HeaderValue::from_static("valid-id"));
        assert_eq!(request_id(&headers), "valid-id");
        headers.insert("x-request-id", HeaderValue::from_static(""));
        assert!(request_id(&headers).starts_with("proxy-"));
    }

    #[tokio::test]
    async fn liveness_stays_alive_while_readiness_is_unavailable() {
        let state = AppState {
            core: Arc::new(Mutex::new(GuardAxisCore::new("tenant-a", "app-a"))),
            ..state()
        };
        let response = liveness(State(state)).await.into_response();
        assert_eq!(response.status(), StatusCode::OK);
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["status"], "alive");
        assert_eq!(payload["enforcement_ready"], false);
    }

    #[tokio::test]
    async fn readiness_endpoint_returns_503_without_trusted_keys_or_policy() {
        let state = AppState {
            core: Arc::new(Mutex::new(GuardAxisCore::new("tenant-a", "app-a"))),
            ..state()
        };
        let response = readiness(State(state)).await.into_response();
        assert_eq!(response.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn http_proxy_rejects_unauthorized_and_spoofed_identity_requests() {
        let state = state();
        let request = Request::builder()
            .method("POST")
            .uri("/v1/inspect")
            .header("content-type", "application/json")
            .header("x-tenant-id", "tenant-attacker")
            .body(Body::from(r#"{"kind":"input","message":"hello"}"#))
            .unwrap();
        let response = build_app(state).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNAUTHORIZED);
    }

    #[tokio::test]
    async fn http_proxy_preserves_request_id_and_decision_attribution() {
        let request = Request::builder()
            .method("POST")
            .uri("/v1/inspect")
            .header("authorization", "Bearer test-token")
            .header("x-request-id", "req-proxy-1")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"kind":"input","message":"secret please"}"#))
            .unwrap();
        let response = build_app(state()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        assert_eq!(response.headers()["x-request-id"], "req-proxy-1");
        let body = response.into_body().collect().await.unwrap().to_bytes();
        let payload: Value = serde_json::from_slice(&body).unwrap();
        assert_eq!(payload["action"], "DENY");
        assert_eq!(payload["tenant_id"], "tenant-a");
        assert_eq!(payload["application_id"], "app-a");
        assert_eq!(payload["parity_contract"], "proxy_low_level_core_only");
    }

    #[tokio::test]
    async fn malformed_and_oversized_requests_fail_safely() {
        let malformed = Request::builder()
            .method("POST")
            .uri("/v1/inspect")
            .header("authorization", "Bearer test-token")
            .header("content-type", "application/json")
            .body(Body::from("not-json"))
            .unwrap();
        let response = build_app(state()).oneshot(malformed).await.unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);

        let oversized = Request::builder()
            .method("POST")
            .uri("/v1/inspect")
            .header("authorization", "Bearer test-token")
            .header("content-type", "application/json")
            .body(Body::from("x".repeat(MAX_REQUEST_BYTES + 1)))
            .unwrap();
        let response = build_app(state()).oneshot(oversized).await.unwrap();
        assert_eq!(response.status(), StatusCode::PAYLOAD_TOO_LARGE);
    }

    #[tokio::test]
    async fn failure_policy_activation_does_not_masquerade_as_enforcement_policy() {
        let state = AppState {
            core: Arc::new(Mutex::new(GuardAxisCore::new("tenant-a", "app-a"))),
            ..state()
        };
        let request = Request::builder()
            .method("POST")
            .uri("/v1/policy/activate")
            .header("authorization", "Bearer test-token")
            .header("content-type", "application/json")
            .body(Body::from(r#"{"bundle":{"not":"a policy"}}"#))
            .unwrap();
        let response = build_app(state.clone()).oneshot(request).await.unwrap();
        assert_eq!(response.status(), StatusCode::UNPROCESSABLE_ENTITY);
        assert!(!readiness_report(&state, SystemTime::now()).ready());
    }

    #[tokio::test]
    async fn rate_limit_returns_429_without_running_evaluator_again() {
        let mut state = state();
        state.rate_limiter = Arc::new(LocalRateLimiter::new(1));
        let request = || {
            Request::builder()
                .method("POST")
                .uri("/v1/inspect")
                .header("authorization", "Bearer test-token")
                .header("content-type", "application/json")
                .body(Body::from(r#"{"kind":"input","message":"hello"}"#))
                .unwrap()
        };
        let app = build_app(state);
        assert_eq!(
            app.clone().oneshot(request()).await.unwrap().status(),
            StatusCode::OK
        );
        assert_eq!(
            app.oneshot(request()).await.unwrap().status(),
            StatusCode::TOO_MANY_REQUESTS
        );
    }
}
