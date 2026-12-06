use axum::body::Body;
use axum::extract::State;
use axum::response::{IntoResponse, Response};
use std::collections::{BTreeSet, VecDeque};
use std::sync::{Arc, Mutex, OnceLock};
use underclass::claude::ClaudeBackend;
use underclass::codex::CodexBackend;
use underclass::copilot::CopilotBackend;
use underclass::flows::FlowRegistry;
use underclass::models::{
    Account, AccountStatus, BackendId, ModelInfo, RequestLogEntry, Surface, now_ms,
};
use underclass::opencode_go::OpencodeGoBackend;
use underclass::pool::PoolCore;
use underclass::provider::BackendMap;
use underclass::proxy::AppState;
use underclass::store::Store;
use underclass::tokens::TokenManager;

type OauthRotation = Result<(String, String), u16>;

#[derive(Default)]
struct MockState {
    failing: BTreeSet<String>,
    server_errors: BTreeSet<String>,
    served_by: VecDeque<String>,
    fourtwonined: VecDeque<String>,
    chat_usage_options: VecDeque<bool>,
    reject_stream_usage: bool,
    /// Remaining 403 responses to serve per bearer token, modelling a redemption-triggered
    /// credential rejection that a token refresh clears.
    forbidden: std::collections::HashMap<String, u32>,
    rotate_on_forbidden: std::collections::HashMap<String, (Arc<Store>, String, String)>,
    disable_on_forbidden: std::collections::HashMap<String, (Arc<AppState>, String)>,
    gates: std::collections::HashMap<String, Arc<ResponseGate>>,
    barriers: std::collections::HashMap<String, Arc<tokio::sync::Barrier>>,
    /// Maps a refresh token to the next `(access_token, refresh_token)` or error status from `/oauth/token`.
    oauth_rotations: std::collections::HashMap<String, VecDeque<OauthRotation>>,
    oauth_calls: std::collections::HashMap<String, usize>,
    oauth_delay_ms: std::collections::HashMap<String, u64>,
    /// Models strict single-active-token invalidation: for any bearer matching a prefix key,
    /// only the exact active token value is accepted; all older tokens get 401.
    strict_active_tokens: std::collections::HashMap<String, String>,
}

#[derive(Default)]
struct ResponseGate {
    entered: tokio::sync::Notify,
    release: tokio::sync::Notify,
}

/// The OpenCode Go gateway. Like the real one it refuses requests without `x-opencode-session`.
/// `go-quota-*` keys have spent their allowance, so the gateway refuses every paid model and
/// keeps serving the free one; any other `go-*` key gets an echo of what the gateway received.
fn mock_opencode_go(
    state: &Arc<Mutex<MockState>>,
    bearer: &str,
    headers: &axum::http::HeaderMap,
    uri: &axum::http::Uri,
    body: &str,
) -> Response {
    let request: serde_json::Value = serde_json::from_str(body).unwrap_or_default();
    let model = request
        .get("model")
        .and_then(|m| m.as_str())
        .unwrap_or_default()
        .to_string();
    if !headers.contains_key("x-opencode-session") {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"type":"error","error":{"type":"MissingSessionID","message":"Request is missing x-opencode-session"}}"#.to_string(),
        )
            .into_response();
    }
    if bearer.starts_with("go-quota-") && model != "beam-free" {
        state
            .lock()
            .unwrap()
            .fourtwonined
            .push_back(bearer.to_string());
        return axum::response::Response::builder()
            .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
            .header(axum::http::header::CONTENT_TYPE, "application/json")
            .header(axum::http::header::RETRY_AFTER, "3600")
            .body(Body::from(
                r#"{"type":"error","error":{"type":"GoUsageLimitError","message":"Go usage limit exceeded"},"metadata":{"limitName":"weekly"}}"#,
            ))
            .unwrap();
    }
    state
        .lock()
        .unwrap()
        .served_by
        .push_back(bearer.to_string());
    let header = |name: &str| {
        headers
            .get(name)
            .and_then(|v| v.to_str().ok())
            .unwrap_or_default()
            .to_string()
    };
    (
        axum::http::StatusCode::OK,
        [(
            axum::http::header::CONTENT_TYPE,
            "application/json".to_string(),
        )],
        serde_json::json!({
            "account": bearer,
            "path": uri.path(),
            "model": model,
            "session": header("x-opencode-session"),
            "user_agent": header("user-agent"),
            "usage": {"prompt_tokens": 11, "completion_tokens": 3},
        })
        .to_string(),
    )
        .into_response()
}

async fn mock_oauth_token(
    State(state): State<Arc<Mutex<MockState>>>,
    body: String,
) -> Response {
    let refresh_token = if body.trim_start().starts_with('{') {
        serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|v| v.get("refresh_token").and_then(|s| s.as_str()).map(str::to_string))
            .unwrap_or_default()
    } else {
        body.split('&')
            .filter_map(|pair| pair.split_once('='))
            .find_map(|(k, v)| (k == "refresh_token").then(|| v.to_string()))
            .unwrap_or_default()
    };

    let delay_ms = {
        let mut s = state.lock().unwrap();
        *s.oauth_calls.entry(refresh_token.clone()).or_insert(0) += 1;
        s.oauth_delay_ms.get(&refresh_token).copied().unwrap_or(0)
    };
    if delay_ms > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay_ms)).await;
    }

    let next = {
        let mut s = state.lock().unwrap();
        let outcome = s
            .oauth_rotations
            .get_mut(&refresh_token)
            .and_then(VecDeque::pop_front);
        if let Some(Ok((ref access, _))) = outcome {
            let matching_prefixes: Vec<String> = s
                .strict_active_tokens
                .keys()
                .filter(|prefix| access.starts_with(prefix.as_str()))
                .cloned()
                .collect();
            for prefix in matching_prefixes {
                s.strict_active_tokens.insert(prefix, access.clone());
            }
        }
        outcome
    };

    match next {
        Some(Ok((access_token, new_refresh_token))) => (
            axum::http::StatusCode::OK,
            axum::Json(serde_json::json!({
                "access_token": access_token,
                "refresh_token": new_refresh_token,
                "expires_in": 3600,
            })),
        )
            .into_response(),
        Some(Err(code)) => (
            axum::http::StatusCode::from_u16(code)
                .unwrap_or(axum::http::StatusCode::INTERNAL_SERVER_ERROR),
            axum::Json(serde_json::json!({"error": "refresh_error"})),
        )
            .into_response(),
        None => (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({"error": "invalid_grant"})),
        )
            .into_response(),
    }
}

async fn mock_responses(
    State(state): State<Arc<Mutex<MockState>>>,
    headers: axum::http::HeaderMap,
    uri: axum::http::Uri,
    body: String,
) -> Response {
    let bearer = headers
        .get(axum::http::header::AUTHORIZATION)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .unwrap_or("unknown")
        .to_string();
    let wants_stream = body.contains("\"stream\": true") || body.contains("\"stream\":true");

    let barrier = state.lock().unwrap().barriers.get(&bearer).cloned();
    if let Some(barrier) = barrier {
        barrier.wait().await;
    }
    let gate = state.lock().unwrap().gates.remove(&bearer);
    if let Some(gate) = gate {
        gate.entered.notify_one();
        gate.release.notified().await;
    }
    let strict_rejected = {
        let s = state.lock().unwrap();
        s.strict_active_tokens
            .iter()
            .any(|(prefix, active)| bearer.starts_with(prefix.as_str()) && bearer != *active)
    };
    if strict_rejected {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"error":{"code":"authentication_error","message":"stale token"}}"#.to_string(),
        )
            .into_response();
    }
    if state.lock().unwrap().server_errors.contains(&bearer) {
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            axum::Json(serde_json::json!({"error": {"code": "server_error"}})),
        )
            .into_response();
    }

    if bearer.starts_with("bad-") {
        return (
            axum::http::StatusCode::UNAUTHORIZED,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"error":{"message":"bad token"}}"#.to_string(),
        )
            .into_response();
    }

    let remaining = state
        .lock()
        .unwrap()
        .forbidden
        .get(&bearer)
        .copied()
        .unwrap_or(0);
    if remaining > 0 {
        state
            .lock()
            .unwrap()
            .forbidden
            .insert(bearer.clone(), remaining - 1);
        let rotation = state.lock().unwrap().rotate_on_forbidden.remove(&bearer);
        if let Some((store, id, token)) = rotation {
            store.update_tokens(
                &id,
                Some(&token),
                Some(&token),
                now_ms() + 3_600_000,
                None,
                None,
            );
        }
        let disable = state.lock().unwrap().disable_on_forbidden.remove(&bearer);
        if let Some((app, id)) = disable {
            let mut pool = app.pool.lock().unwrap();
            pool.set_status(&id, AccountStatus::Disabled, 0);
            app.store
                .update_account_status(&id, AccountStatus::Disabled, 0);
        }
        return (
            axum::http::StatusCode::FORBIDDEN,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"error":{"message":"credential rejected"}}"#.to_string(),
        )
            .into_response();
    }

    if bearer.starts_with("go-") {
        return mock_opencode_go(&state, &bearer, &headers, &uri, &body);
    }

    // A model-scoped refusal applies to one model only, the way Anthropic's weekly
    // other-models window does.
    let requested_model = serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| {
            value
                .get("model")
                .and_then(|m| m.as_str())
                .map(str::to_string)
        })
        .unwrap_or_default();
    if bearer.starts_with("tok-unsupported-") && requested_model == "gpt-6-astra" {
        return (
            axum::http::StatusCode::BAD_REQUEST,
            axum::Json(serde_json::json!({
                "detail": "The 'gpt-6-astra' model is not supported when using Codex with a ChatGPT account."
            })),
        ).into_response();
    }
    let model_scoped_refusal = bearer.starts_with("claude-model-quota-")
        && uri.path().ends_with("/messages")
        && requested_model == "claude-opus-5-5";
    let failing = state.lock().unwrap().failing.contains(&bearer)
        || bearer.starts_with("tok-late-quota-")
        || (bearer.starts_with("claude-quota-") && uri.path().ends_with("/messages"))
        || model_scoped_refusal;
    if failing {
        state.lock().unwrap().fourtwonined.push_back(bearer.clone());
        if uri.path().ends_with("/messages") {
            // Anthropic reports the exhausted subscription window on the response headers: a
            // rejected shared window blocks the account, a rejected model window blocks the
            // model only.
            let reset = (now_ms() / 1000 + 3600).to_string();
            let model_scoped = bearer.starts_with("claude-model-quota-");
            fn name(value: &'static str) -> axum::http::header::HeaderName {
                axum::http::header::HeaderName::from_static(value)
            }
            let mut headers = vec![
                (
                    name("anthropic-ratelimit-unified-status"),
                    "rejected".to_string(),
                ),
                (name("anthropic-ratelimit-unified-reset"), reset),
            ];
            if model_scoped {
                headers.push((
                    name("anthropic-ratelimit-unified-5h-status"),
                    "allowed".to_string(),
                ));
                headers.push((
                    name("anthropic-ratelimit-unified-7d-status"),
                    "allowed".to_string(),
                ));
                headers.push((
                    name("anthropic-ratelimit-unified-7d_oi-status"),
                    "rejected".to_string(),
                ));
            }
            let mut builder = axum::response::Response::builder()
                .status(axum::http::StatusCode::TOO_MANY_REQUESTS)
                .header(axum::http::header::CONTENT_TYPE, "application/json");
            for (name, value) in headers {
                builder = builder.header(name, value);
            }
            return builder
                .body(axum::body::Body::from(
                    r#"{"type":"error","error":{"type":"rate_limit_error","message":"rate limit exceeded"}}"#,
                ))
                .unwrap();
        }
        return (
            axum::http::StatusCode::TOO_MANY_REQUESTS,
            [(
                axum::http::header::CONTENT_TYPE,
                "application/json".to_string(),
            )],
            r#"{"error":{"code":"usage_limit_reached","message":"usage limit reached"}}"#
                .to_string(),
        )
            .into_response();
    }

    state.lock().unwrap().served_by.push_back(bearer.clone());
    if uri.path().ends_with("/messages") {
        // Echo what the Anthropic upstream received, so the test can assert the credential
        // swap, the forwarded client headers, and the verbatim body.
        let header = |name: &str| {
            headers
                .get(name)
                .and_then(|v| v.to_str().ok())
                .unwrap_or_default()
                .to_string()
        };
        let mut response = (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json".to_string())],
            serde_json::json!({
                "account": bearer,
                "app": header("x-app"),
                "beta": header("anthropic-beta"),
                "session": header("x-claude-code-session-id"),
                "body": serde_json::from_str::<serde_json::Value>(&body).unwrap_or(serde_json::Value::Null),
                "raw": body,
                "usage": {"input_tokens": 11, "output_tokens": 3}
            })
            .to_string(),
        )
            .into_response();
        if bearer.starts_with("claude-late-window-") {
            response.headers_mut().insert(
                "anthropic-ratelimit-unified-5h-utilization",
                "1.0".parse().unwrap(),
            );
            response.headers_mut().insert(
                "anthropic-ratelimit-unified-5h-reset",
                (now_ms() / 1000 + 3600).to_string().parse().unwrap(),
            );
        }
        return response;
    }
    let chat = uri.path().ends_with("/chat/completions");
    if chat {
        let enabled = serde_json::from_str::<serde_json::Value>(&body)
            .ok()
            .and_then(|value| {
                value
                    .pointer("/stream_options/include_usage")
                    .and_then(|v| v.as_bool())
            })
            == Some(true);
        let mut mock = state.lock().unwrap();
        mock.chat_usage_options.push_back(enabled);
        if enabled && mock.reject_stream_usage {
            return (
                axum::http::StatusCode::BAD_REQUEST,
                [(
                    axum::http::header::CONTENT_TYPE,
                    "application/json".to_string(),
                )],
                r#"{"error":{"message":"stream_options.include_usage unsupported"}}"#.to_string(),
            )
                .into_response();
        }
    }
    if serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("overload").and_then(|flag| flag.as_bool()))
        == Some(true)
    {
        // A 200 stream that fails before any output, like upstream capacity errors in practice.
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            "event: response.created\ndata: {\"type\":\"response.created\"}\n\nevent: response.failed\ndata: {\"type\":\"response.failed\",\"response\":{\"error\":{\"code\":\"server_is_overloaded\",\"message\":\"Selected model is at capacity. Please try a different model.\"}}}\n\n",
        ).into_response();
    }
    if bearer.starts_with("tok-ovl-") && wants_stream {
        // The shape Codex upstream sends today: a 200 stream, a pause, then a stream `error` event
        // whose code is nested under `error`.
        let stream = futures::stream::unfold(0, |step| async move {
            match step {
                0 => Some((
                    Ok::<_, std::io::Error>(axum::body::Bytes::from_static(
                        b"event: response.created\ndata: {\"type\":\"response.created\"}\n\n",
                    )),
                    1,
                )),
                1 => {
                    tokio::time::sleep(std::time::Duration::from_millis(50)).await;
                    Some((Ok(axum::body::Bytes::from_static(b"event: error\ndata: {\"type\":\"error\",\"error\":{\"type\":\"service_unavailable_error\",\"code\":\"server_is_overloaded\",\"message\":\"Selected model is at capacity. Please try a different model.\"}}\n\n")), 2))
                }
                _ => None,
            }
        });
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(stream),
        )
            .into_response();
    }
    if bearer.starts_with("tok-late-ovl-") && wants_stream {
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            "data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\nevent: error\ndata: {\"type\":\"error\",\"error\":{\"code\":\"server_is_overloaded\"}}\n\n",
        ).into_response();
    }
    if serde_json::from_str::<serde_json::Value>(&body)
        .ok()
        .and_then(|value| value.get("slow_abort").and_then(|flag| flag.as_bool()))
        == Some(true)
    {
        let stream = futures::stream::unfold(0, |step| async move {
            match step {
                0 => Some((Ok::<_, std::io::Error>(axum::body::Bytes::from_static(b"data: {\"type\":\"response.output_text.delta\",\"delta\":\"partial\"}\n\n")), 1)),
                1 => {
                    tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                    Some((Ok(axum::body::Bytes::from_static(b"data: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":3}}}\n\n")), 2))
                }
                _ => None,
            }
        });
        return (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "text/event-stream")],
            Body::from_stream(stream),
        )
            .into_response();
    }
    let usage_event = if chat {
        "data: {\"usage\":{\"prompt_tokens\":11,\"completion_tokens\":3}}\n\n"
    } else {
        "event: response.completed\ndata: {\"type\":\"response.completed\",\"response\":{\"usage\":{\"input_tokens\":11,\"output_tokens\":3}}}\n\n"
    };
    let payload = format!(
        "data: {{\"type\":\"response.started\",\"account\":\"{bearer}\"}}\n\ndata: {{\"type\":\"output_text.delta\",\"delta\":\"hello from {bearer}\"}}\n\n{usage_event}data: [DONE]\n\n"
    );
    if wants_stream {
        (
            axum::http::StatusCode::OK,
            [(
                axum::http::header::CONTENT_TYPE,
                "text/event-stream".to_string(),
            )],
            payload,
        )
            .into_response()
    } else {
        (
            axum::http::StatusCode::OK,
            [(axum::http::header::CONTENT_TYPE, "application/json".to_string())],
            if chat { format!(r#"{{"account":"{bearer}","usage":{{"prompt_tokens":11,"completion_tokens":3}}}}"#) }
            else { format!(r#"{{"account":"{bearer}","output_text":"hello from {bearer}","usage":{{"input_tokens":11,"output_tokens":3}}}}"#) },
        ).into_response()
    }
}

/// Starts the shared mock upstream on a dedicated OS thread and returns its state.
///
/// The server deliberately does not live on a test's own runtime: every `#[tokio::test]` builds
/// and then drops its runtime, which would cancel the server task and leave the cached URL
/// pointing at a dead port for every later test in the binary. A dedicated thread with its own
/// runtime keeps the server reachable for the lifetime of the test process.
fn mock_upstream() -> &'static Arc<Mutex<MockState>> {
    static STATE: OnceLock<Arc<Mutex<MockState>>> = OnceLock::new();
    static URL: OnceLock<String> = OnceLock::new();
    let state = STATE.get_or_init(Default::default);
    URL.get_or_init(|| {
        let (tx, rx) = std::sync::mpsc::channel();
        let served = state.clone();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(async move {
                let app = axum::Router::new()
                    .route("/oauth/token", axum::routing::post(mock_oauth_token))
                    .fallback(mock_responses)
                    .with_state(served);
                let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
                let addr = listener.local_addr().unwrap();
                tx.send(addr).unwrap();
                axum::serve(listener, app).await.unwrap();
            });
        });
        let addr = rx.recv().expect("mock upstream failed to bind");
        unsafe {
            std::env::set_var("UNDERCLASS_CODEX_UPSTREAM", format!("http://{addr}"));
            std::env::set_var("UNDERCLASS_CODEX_ISSUER", format!("http://{addr}"));
            std::env::set_var("UNDERCLASS_COPILOT_UPSTREAM", format!("http://{addr}"));
            std::env::set_var("UNDERCLASS_CLAUDE_UPSTREAM", format!("http://{addr}"));
            std::env::set_var(
                "UNDERCLASS_CLAUDE_TOKEN_URL",
                format!("http://{addr}/oauth/token"),
            );
            std::env::set_var("UNDERCLASS_OPENCODE_GO_UPSTREAM", format!("http://{addr}"));
        }
        format!("http://{addr}")
    });
    state
}

fn account(id: &str, backend: BackendId, token: &str) -> Account {
    let ts = now_ms();
    Account {
        id: id.into(),
        backend,
        label: id.into(),
        refresh_token: Some(format!("refresh-{id}")),
        access_token: Some(token.into()),
        expires_at: ts + 3_600_000,
        token_refreshed_at: ts,
        account_id: Some(format!("chatgpt-{id}")),
        residency: None,
        enterprise_url: None,
        plan: None,
        disabled_reason: None,
        status: AccountStatus::Healthy,
        reset_at: 0,
        created_at: ts,
        updated_at: ts,
    }
}

fn codex_account(id: &str, token: &str) -> Account {
    account(id, BackendId::Codex, token)
}

fn copilot_account(id: &str, token: &str) -> Account {
    let mut a = account(id, BackendId::Copilot, "unused-access");
    a.refresh_token = Some(token.to_string());
    a
}

/// An OpenCode Go account as enrollment stores it: the key as an access token that expired at
/// the epoch, with no refresh token.
fn opencode_go_account(id: &str, key: &str) -> Account {
    let mut a = account(id, BackendId::OpencodeGo, key);
    a.refresh_token = None;
    a.expires_at = 0;
    a.account_id = None;
    a
}

fn opencode_go_model(upstream: &str, context: i64) -> ModelInfo {
    ModelInfo {
        id: underclass::opencode_go::catalog_id(upstream),
        name: upstream.into(),
        context,
        input: context,
        output: 128_000,
    }
}

/// The surfaces the end-to-end app serves.
fn openai_surfaces() -> std::collections::HashMap<BackendId, Vec<Surface>> {
    std::collections::HashMap::from([
        (BackendId::Codex, vec![Surface::OpenAI]),
        (BackendId::Copilot, vec![Surface::OpenAI]),
        (BackendId::Claude, vec![Surface::Anthropic]),
    ])
}

fn backend_surfaces(backends: &BackendMap) -> std::collections::HashMap<BackendId, Vec<Surface>> {
    backends
        .iter()
        .map(|(id, backend)| (*id, backend.surfaces().to_vec()))
        .collect()
}

fn model(id: &str) -> ModelInfo {
    ModelInfo {
        id: id.into(),
        name: id.into(),
        context: 400_000,
        input: 272_000,
        output: 128_000,
    }
}

async fn spawn_app(
    store: Arc<Store>,
    cooldown_ms: i64,
) -> (String, Arc<Mutex<VecDeque<RequestLogEntry>>>) {
    let resets = Arc::new(underclass::resets::ResetManager::new(
        reqwest::Client::new(),
        "http://127.0.0.1:1".to_string(),
        false,
    ));
    let (base, state) =
        spawn_app_with_resets(store, cooldown_ms, resets, reqwest::Client::new()).await;
    (base, state.logs.clone())
}

async fn spawn_app_with_resets(
    store: Arc<Store>,
    cooldown_ms: i64,
    resets: Arc<underclass::resets::ResetManager>,
    client: reqwest::Client,
) -> (String, Arc<AppState>) {
    let tokens = Arc::new(TokenManager::new(store.clone(), client.clone()));
    let mut backends: BackendMap = std::collections::HashMap::new();
    backends.insert(BackendId::Codex, Arc::new(CodexBackend { cooldown_ms }));
    backends.insert(BackendId::Copilot, Arc::new(CopilotBackend { cooldown_ms }));
    backends.insert(BackendId::Claude, Arc::new(ClaudeBackend { cooldown_ms }));
    backends.insert(
        BackendId::OpencodeGo,
        Arc::new(OpencodeGoBackend { cooldown_ms }),
    );
    let core = PoolCore::new(&store, backend_surfaces(&backends));
    let pool = Arc::new(Mutex::new(core));
    let logs: Arc<Mutex<VecDeque<RequestLogEntry>>> = Arc::new(Mutex::new(VecDeque::new()));
    let state = Arc::new(AppState {
        store,
        pool,
        tokens,
        backends: Arc::new(backends),
        client,
        logs: logs.clone(),
        flows: FlowRegistry::default(),
        proxy_key: Some("test-key".to_string()),
        ui_token: "unused".to_string(),
        resets,
        stream_usage_unsupported: Mutex::new(Default::default()),
        observations: Mutex::new(Default::default()),
        stats_retention_days: 730,
    });

    let v1 = axum::Router::new()
        .route("/models", axum::routing::get(underclass::proxy::models))
        .route("/responses", axum::routing::post(underclass::proxy::infer))
        .route(
            "/chat/completions",
            axum::routing::post(underclass::proxy::infer),
        )
        .route(
            "/messages",
            axum::routing::post(underclass::proxy::messages),
        )
        .route(
            "/messages/count_tokens",
            axum::routing::post(underclass::proxy::messages),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            underclass::proxy::require_proxy_key,
        ))
        .with_state(state.clone());

    let anthropic_alias = axum::Router::new()
        .route(
            "/messages",
            axum::routing::post(underclass::proxy::messages),
        )
        .route(
            "/messages/count_tokens",
            axum::routing::post(underclass::proxy::messages),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            underclass::proxy::require_proxy_key,
        ))
        .with_state(state.clone());

    let admin = axum::Router::new()
        .route(
            "/admin/api/monitor",
            axum::routing::get(underclass::monitor::snapshot),
        )
        .route(
            "/admin/api/usage",
            axum::routing::get(underclass::ui::usage_summary),
        )
        .route(
            "/admin/api/usage/requests",
            axum::routing::get(underclass::ui::usage_requests),
        )
        .route(
            "/admin/api/stats",
            axum::routing::get(underclass::stats_api::stats_handler),
        )
        .route(
            "/admin/api/accounts/{id}/disable",
            axum::routing::post(underclass::ui::disable_account),
        )
        .route(
            "/admin/api/accounts/{id}/enable",
            axum::routing::post(underclass::ui::enable_account),
        )
        .route(
            "/admin/api/accounts/{id}/refresh",
            axum::routing::post(underclass::ui::refresh_account),
        )
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            underclass::ui::require_ui_token,
        ));
    let app = axum::Router::new()
        .nest("/v1", v1)
        .merge(anthropic_alias)
        .merge(admin)
        .layer(axum::middleware::from_fn(
            underclass::correlation::middleware,
        ))
        .with_state(state.clone());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_mid_stream_overload_is_recorded() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    store.upsert_account(&codex_account("acc-ovl", "tok-overload"));
    let (base, logs) = spawn_app(store.clone(), 400).await;
    let http = reqwest::Client::new();
    let response = http.post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "gpt-5.5", "input": "hi", "stream": true, "overload": true}))
        .send().await.unwrap();
    assert_eq!(
        response.status(),
        200,
        "mid-stream failures keep the upstream status"
    );
    assert!(
        response.text().await.unwrap().contains("response.failed"),
        "failure passes through to the client"
    );

    let mut row = None;
    for _ in 0..50 {
        row = store
            .usage_records(&Default::default())
            .unwrap()
            .into_iter()
            .next();
        if row.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    let row = row.expect("usage row written when the stream ends");
    assert_eq!(row.stream_outcome.as_deref(), Some("failed"));
    assert_eq!(row.error_code.as_deref(), Some("server_is_overloaded"));
    assert_eq!(row.saw_output, Some(false));
    assert!(row.duration_ms.is_some());
    let entry = logs
        .lock()
        .unwrap()
        .iter()
        .find(|e| e.request_id == row.request_id)
        .cloned()
        .unwrap();
    assert_eq!(entry.stream_outcome.as_deref(), Some("failed"));
    assert_eq!(entry.error_code.as_deref(), Some("server_is_overloaded"));

    // Windows are half-open at `now`; step past the millisecond the event was stamped with.
    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    let stats: serde_json::Value = http
        .get(format!("{base}/admin/api/stats?since=1h&bucket=minute"))
        .header("Authorization", "Bearer unused")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(stats["totals"]["events"]["overloaded"], 1, "{stats}");
    assert_eq!(stats["totals"]["outcomes"]["failed"], 1, "{stats}");
    assert_eq!(stats["totals"]["requests"], 1);
    assert!(
        !stats.to_string().contains("capacity. Please"),
        "upstream message text must not be stored"
    );
    let denied = http
        .get(format!("{base}/admin/api/stats"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_full_pool_story() {
    let mock = mock_upstream();

    let store = Arc::new(Store::in_memory().unwrap());
    let m = model("gpt-5.5");
    store.set_catalog(BackendId::Codex, &[m.clone()]);
    store.set_catalog(BackendId::Copilot, &[m]);
    store.upsert_account(&codex_account("acc-1", "tok-acc-1"));
    store.upsert_account(&copilot_account("acc-2", "cop-acc-2"));
    let (base, logs) = spawn_app(store.clone(), 400).await;
    let http = reqwest::Client::new();

    let post = |key: Option<&str>, stream: bool| {
        let http = http.clone();
        let base = base.clone();
        let key = key.map(str::to_string);
        async move {
            let mut body = serde_json::json!({"model": "gpt-5.5", "input": "hi", "stream": stream});
            if let Some(k) = &key {
                body["prompt_cache_key"] = serde_json::Value::String(k.clone());
            }
            let request_id = uuid::Uuid::new_v4().to_string();
            let response = http
                .post(format!("{base}/v1/responses"))
                .header("Authorization", "Bearer test-key")
                .header("x-request-id", &request_id)
                .json(&body)
                .send()
                .await
                .unwrap();
            assert_eq!(response.headers()["x-request-id"], request_id);
            response
        }
    };

    // phase 1: success + streaming passthrough + stickiness
    let r1 = post(Some("sess-a"), true).await;
    assert_eq!(r1.status(), 200);
    assert_eq!(
        r1.headers().get(axum::http::header::CONTENT_TYPE).unwrap(),
        "text/event-stream"
    );
    let body1 = r1.text().await.unwrap();
    assert!(
        body1.contains("[DONE]"),
        "stream passthrough broken: {body1}"
    );
    assert!(
        body1.contains("hello from tok-acc-1"),
        "unexpected payload: {body1}"
    );

    let r2 = post(Some("sess-a"), true).await;
    let body2 = r2.text().await.unwrap();
    assert!(
        body2.contains("hello from tok-acc-1"),
        "sticky session moved accounts: {body2}"
    );
    let rows = store
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("sess-a".into()),
            ..Default::default()
        })
        .unwrap();
    let denied = http
        .get(format!("{base}/admin/api/monitor"))
        .send()
        .await
        .unwrap();
    assert_eq!(denied.status(), 401);
    let monitor = http
        .get(format!("{base}/admin/api/monitor"))
        .bearer_auth("unused")
        .send()
        .await
        .unwrap();
    assert_eq!(monitor.status(), 200);
    let monitor_text = monitor.text().await.unwrap();
    assert!(!monitor_text.contains("sess-a"));
    assert!(!monitor_text.contains("tok-acc-1"));
    assert!(!monitor_text.contains("refresh-acc-1"));
    let monitor: serde_json::Value = serde_json::from_str(&monitor_text).unwrap();
    assert_eq!(monitor["accounts"].as_array().unwrap().len(), 2);
    assert_eq!(monitor["month"]["attempts"], 2);
    assert_eq!(monitor["minute_bins"].as_array().unwrap().len(), 60);
    assert_eq!(rows.len(), 2);
    assert!(rows.iter().all(|r| r.input_tokens == Some(11)
        && r.output_tokens == Some(3)
        && r.account_id == "acc-1"));

    // phase 2: an unsticky request is served by the pool
    let r3 = post(None, false).await;
    assert_eq!(r3.status(), 200);

    // phase 3: quota on the bound account -> transparent failover to the other backend
    mock.lock().unwrap().failing.insert("tok-acc-1".into());
    let r4 = post(Some("sess-a"), true).await;
    assert_eq!(r4.status(), 200, "quota on bound account must fail over");
    let failover_id = r4.headers()["x-request-id"].to_str().unwrap().to_owned();
    let body4 = r4.text().await.unwrap();
    assert!(
        body4.contains("hello from cop-acc-2"),
        "failover should land on the healthy copilot account (bearer = its stored token): {body4}"
    );
    assert!(
        mock.lock()
            .unwrap()
            .fourtwonined
            .contains(&"tok-acc-1".to_string()),
        "mock never saw the 429-causing request for acc-1"
    );
    assert!(
        logs.lock()
            .unwrap()
            .iter()
            .filter(|entry| entry.request_id == failover_id)
            .count()
            >= 2,
        "failed and successful attempts must share the correlation ID in request history"
    );
    let rows = store
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("sess-a".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(
        rows.iter().filter(|r| r.request_id == failover_id).count(),
        2
    );
    assert_eq!(
        rows.iter()
            .find(|r| r.request_id == failover_id && r.account_id == "acc-1")
            .unwrap()
            .input_tokens,
        None
    );
    assert_eq!(
        rows.iter()
            .find(|r| r.request_id == failover_id && r.account_id == "acc-2")
            .unwrap()
            .input_tokens,
        Some(11)
    );

    let summary = http
        .get(format!(
            "{base}/admin/api/usage?from_ms=0&group_by=account_id"
        ))
        .header("Authorization", "Bearer unused")
        .send()
        .await
        .unwrap();
    assert_eq!(summary.status(), 200);
    let groups: serde_json::Value = summary.json().await.unwrap();
    assert!(
        groups["groups"]
            .as_array()
            .unwrap()
            .iter()
            .any(|g| g["account_id"] == "acc-2" && g["input_tokens"].as_i64().unwrap() >= 11)
    );
    let filtered = http.get(format!("{base}/admin/api/usage/requests?from_ms=0&to_ms={}&model=gpt-5.5&account_id=acc-2&cache_key=sess-a", now_ms() + 100_000))
        .header("Authorization", "Bearer unused").send().await.unwrap();
    assert_eq!(filtered.status(), 200);
    let filtered_body: serde_json::Value = filtered.json().await.unwrap();
    let filtered_rows = filtered_body["requests"].as_array().unwrap();
    assert_eq!(filtered_rows.len(), 1);
    assert_eq!(filtered_rows[0]["input_tokens"], 11);
    let forbidden = http
        .get(format!("{base}/admin/api/usage"))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden.status(), 401);
    let forbidden_details = http
        .get(format!("{base}/admin/api/usage/requests"))
        .send()
        .await
        .unwrap();
    assert_eq!(forbidden_details.status(), 401);

    // phase 4: both accounts exhausted -> fail fast with earliest reset
    mock.lock().unwrap().failing.insert("cop-acc-2".into());
    let r5 = post(Some("sess-c"), true).await;
    assert_eq!(r5.status(), 429, "saturation must fail fast");
    let retry_after = r5
        .headers()
        .get(axum::http::header::RETRY_AFTER)
        .expect("saturation response missing Retry-After")
        .to_str()
        .unwrap()
        .to_string();
    assert!(
        retry_after.parse::<u64>().is_ok(),
        "Retry-After not numeric"
    );

    let accounts = store.list_accounts();
    let cooling: Vec<_> = accounts
        .iter()
        .filter(|a| a.status == AccountStatus::Cooling)
        .collect();
    assert_eq!(
        cooling.len(),
        2,
        "both accounts should be cooling after 429s"
    );

    // phase 5: cooldown expiry restores the pool automatically
    tokio::time::sleep(std::time::Duration::from_millis(600)).await;
    {
        let mut mock = mock.lock().unwrap();
        mock.failing.remove("tok-acc-1");
        mock.failing.remove("cop-acc-2");
    }
    let r6 = post(Some("sess-d"), true).await;
    assert_eq!(
        r6.status(),
        200,
        "accounts must return to rotation after cooldown"
    );
    let body6 = r6.text().await.unwrap();
    assert!(
        body6.contains("hello from tok-acc-"),
        "served by a pool account"
    );

    // persisted cooling rows are normalized (what the sync loop / a restart does)
    let mut fresh_core = PoolCore::new(&store, openai_surfaces());
    fresh_core.sync_from_store(&store);
    let accounts = store.list_accounts();
    assert!(
        accounts.iter().all(|a| a.status == AccountStatus::Healthy),
        "stale cooling rows must be normalized in the store: {accounts:?}"
    );

    // phase 6: request log records the serving account
    {
        let log = logs.lock().unwrap();
        let entry = log
            .iter()
            .find(|e| e.sticky == "sess-a")
            .expect("log entry for sess-a");
        assert_eq!(entry.account.as_deref(), Some("acc-1"));
        assert_eq!(entry.backend.as_deref(), Some("codex"));
        assert_eq!(entry.status, 200);
    }

    // phase 7: 401 on one backend fails over and marks auth_error
    let store2 = Arc::new(Store::in_memory().unwrap());
    let m2 = model("m");
    store2.set_catalog(BackendId::Codex, &[m2.clone()]);
    store2.set_catalog(BackendId::Copilot, &[m2]);
    store2.upsert_account(&codex_account("acc-1", "bad-token"));
    store2.upsert_account(&copilot_account("acc-2", "tok-good"));
    let (base2, _logs2) = spawn_app(store2.clone(), 400).await;
    let resp = http
        .post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "m", "messages": [{"role":"user","content":"hi"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(
        resp.status(),
        200,
        "401 on codex must fail over to copilot account"
    );
    let acc1 = store2.get_account("acc-1").unwrap();
    assert_eq!(
        acc1.status,
        AccountStatus::AuthError,
        "401 must mark auth_error"
    );
    let acc2 = store2.get_account("acc-2").unwrap();
    assert_eq!(acc2.status, AccountStatus::Healthy);
    let streamed_chat = http.post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,"prompt_cache_key":"chat-session"}))
        .send().await.unwrap();
    assert_eq!(streamed_chat.status(), 200);
    streamed_chat.text().await.unwrap();
    assert_eq!(mock.lock().unwrap().chat_usage_options.back(), Some(&true));
    let chat_rows = store2
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("chat-session".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(chat_rows.len(), 1);
    assert_eq!(
        (chat_rows[0].input_tokens, chat_rows[0].output_tokens),
        (Some(11), Some(3))
    );
    mock.lock().unwrap().reject_stream_usage = true;
    let fallback_chat = http.post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,"prompt_cache_key":"chat-fallback"}))
        .send().await.unwrap();
    assert_eq!(fallback_chat.status(), 200);
    fallback_chat.text().await.unwrap();
    let after_fallback = http.post(format!("{base2}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","messages":[{"role":"user","content":"hi"}],"stream":true,"prompt_cache_key":"chat-after-fallback"}))
        .send().await.unwrap();
    assert_eq!(after_fallback.status(), 200);
    after_fallback.text().await.unwrap();
    let options = mock.lock().unwrap().chat_usage_options.clone();
    assert!(options.len() >= 4);
    assert_eq!(
        options.iter().rev().take(3).copied().collect::<Vec<_>>(),
        vec![false, false, true]
    );
    let fallback_rows = store2
        .usage_records(&underclass::store::UsageQuery {
            cache_key: Some("chat-fallback".into()),
            ..Default::default()
        })
        .unwrap();
    assert_eq!(fallback_rows.len(), 2);
    assert!(
        fallback_rows
            .iter()
            .any(|r| r.status == 400 && r.input_tokens.is_none())
    );
    assert!(
        fallback_rows
            .iter()
            .any(|r| r.status == 200 && r.input_tokens == Some(11))
    );
    mock.lock().unwrap().reject_stream_usage = false;

    let aborted = http.post(format!("{base2}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model":"m","input":"hi","stream":true,"prompt_cache_key":"aborted-session","slow_abort":true}))
        .send().await.unwrap();
    assert_eq!(aborted.status(), 200);
    drop(aborted);
    let abort_rows = tokio::time::timeout(std::time::Duration::from_secs(1), async {
        loop {
            let rows = store2
                .usage_records(&underclass::store::UsageQuery {
                    cache_key: Some("aborted-session".into()),
                    ..Default::default()
                })
                .unwrap();
            if !rows.is_empty() {
                break rows;
            }
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("aborted stream was never recorded");
    assert_eq!(abort_rows.len(), 1);
    assert_eq!(
        (abort_rows[0].input_tokens, abort_rows[0].output_tokens),
        (None, None)
    );

    // phase 8: models endpoint + auth enforcement
    let models = http
        .get(format!("{base}/v1/models"))
        .header("Authorization", "Bearer test-key")
        .send()
        .await
        .unwrap();
    assert_eq!(models.status(), 200);
    let models_body: serde_json::Value = models.json().await.unwrap();
    let ids: Vec<&str> = models_body["data"]
        .as_array()
        .unwrap()
        .iter()
        .map(|m| m["id"].as_str().unwrap())
        .collect();
    assert!(ids.contains(&"gpt-5.5"));

    let unauth = http
        .post(format!("{base}/v1/responses"))
        .json(&serde_json::json!({"model": "gpt-5.5"}))
        .send()
        .await
        .unwrap();
    assert_eq!(unauth.status(), 401, "missing proxy key must be rejected");

    store.delete_account("acc-1");
    let history = store
        .usage_records(&underclass::store::UsageQuery {
            account_id: Some("acc-1".into()),
            ..Default::default()
        })
        .unwrap();
    assert!(
        !history.is_empty(),
        "account removal must retain token accounting history"
    );
}

/// A 403 that clears after a token refresh must not escalate the account to `auth_error`:
/// selection never returns an `AuthError` account, so a single redemption-triggered 403 would
/// otherwise strand a perfectly good subscription outside the pool with no way back.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_forbidden_403_refreshes_instead_of_bricking_account() {
    let mock = mock_upstream();
    // Copilot accounts are used deliberately: their `force_refresh` returns the stored token
    // without a network round trip, so this exercises the 403 path hermetically.
    let store = Arc::new(Store::in_memory().unwrap());
    let m = model("m");
    store.set_catalog(BackendId::Codex, &[m.clone()]);
    store.set_catalog(BackendId::Copilot, &[m]);
    store.upsert_account(&copilot_account("cop-403", "cop-403-token"));
    mock.lock()
        .unwrap()
        .forbidden
        .insert("cop-403-token".into(), 1);
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let resp = reqwest::Client::new()
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "m", "input": "hi", "stream": true}))
        .send()
        .await
        .unwrap();
    let status = resp.status();
    let body = resp.text().await.unwrap();
    assert_eq!(status, 200, "403 account body: {body}");
    assert!(
        body.contains("cop-403-token"),
        "the 403 account must be retried after refresh and serve the request, got: {body}"
    );
    assert_eq!(
        store.get_account("cop-403").unwrap().status,
        AccountStatus::Healthy,
        "a 403 cleared by one token refresh must not mark the account auth_error"
    );
    assert_eq!(
        mock.lock().unwrap().forbidden.get("cop-403-token"),
        Some(&0)
    );
    let rows = wait_for_rows(&store, 2).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        rows.iter().map(|row| row.status).collect::<BTreeSet<_>>(),
        BTreeSet::from([200, 403])
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_auth_retry_uses_rotated_store_credentials() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Copilot, &[model("m")]);
    store.upsert_account(&copilot_account("cop-rotated", "cop-rotated-old"));
    {
        let mut mock = mock.lock().unwrap();
        mock.forbidden.insert("cop-rotated-old".into(), 2);
        mock.rotate_on_forbidden.insert(
            "cop-rotated-old".into(),
            (
                store.clone(),
                "cop-rotated".into(),
                "cop-rotated-new".into(),
            ),
        );
    }
    let (base, _) = spawn_app(store.clone(), 400).await;
    let response = post_model(&base, "m", None).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["account"],
        "cop-rotated-new"
    );
    assert_eq!(mock.lock().unwrap().forbidden["cop-rotated-old"], 1);
    let rows = wait_for_rows(&store, 2).await;
    assert_eq!(rows.len(), 2);
    assert_eq!(
        store.get_account("cop-rotated").unwrap().status,
        AccountStatus::Healthy
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_auth_retry_stops_after_second_forbidden() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Copilot, &[model("m")]);
    store.upsert_account(&copilot_account("cop-rejected", "cop-rejected-token"));
    mock.lock()
        .unwrap()
        .forbidden
        .insert("cop-rejected-token".into(), 3);
    let (base, _) = spawn_app(store.clone(), 400).await;
    let response = post_model(&base, "m", None).await;
    assert_eq!(response.status(), 403);
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("credential rejected")
    );
    assert_eq!(mock.lock().unwrap().forbidden["cop-rejected-token"], 1);
    assert_eq!(
        store.get_account("cop-rejected").unwrap().status,
        AccountStatus::AuthError
    );
    assert_eq!(wait_for_rows(&store, 2).await.len(), 2);
}

async fn post_model(base: &str, model: &str, sticky: Option<&str>) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": model, "input": "hi", "prompt_cache_key": sticky}))
        .send()
        .await
        .unwrap()
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_http_500_tries_healthy_spare_including_sticky_sessions() {
    let mock = mock_upstream();
    for sticky in [None, Some("sticky-500")] {
        let store = Arc::new(Store::in_memory().unwrap());
        store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
        let primary = if sticky.is_some() {
            "tok-500-sticky"
        } else {
            "tok-500-fresh"
        };
        store.upsert_account(&codex_account("primary-a", primary));
        store.upsert_account(&codex_account("spare-b", "tok-500-spare"));
        let (base, _) = spawn_app(store.clone(), 400).await;
        if sticky.is_some() {
            let warm = post_model(&base, "gpt-5.5", sticky).await;
            assert_eq!(warm.status(), 200);
            assert_eq!(
                warm.json::<serde_json::Value>().await.unwrap()["account"],
                primary
            );
            wait_for_rows(&store, 1).await;
        }
        mock.lock().unwrap().server_errors.insert(primary.into());
        let response = post_model(&base, "gpt-5.5", sticky).await;
        assert_eq!(response.status(), 200);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["account"],
            "tok-500-spare"
        );
        let rows = wait_for_rows(&store, if sticky.is_some() { 3 } else { 2 }).await;
        let failed: Vec<_> = rows.iter().filter(|row| row.status == 500).collect();
        assert_eq!(
            failed.len(),
            1,
            "a failed primary must not consume the spare's attempt"
        );
        assert_eq!(failed[0].account_id, "primary-a");
        let retry = rows.iter().find(|row| row.account_id == "spare-b").unwrap();
        assert_eq!(retry.request_id, failed[0].request_id);
        assert_eq!(
            store.get_account("primary-a").unwrap().status,
            AccountStatus::Healthy
        );
        if sticky.is_some() {
            let next = post_model(&base, "gpt-5.5", sticky).await;
            assert_eq!(
                next.json::<serde_json::Value>().await.unwrap()["account"],
                "tok-500-spare"
            );
        }
        mock.lock().unwrap().server_errors.remove(primary);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_nonquota_failure_is_not_erased_by_later_quota_and_unrelated_accounts() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    store.upsert_account(&codex_account("a-transient", "tok-mixed-500"));
    store.upsert_account(&codex_account("b-quota", "tok-mixed-quota"));
    store.upsert_account(&copilot_account("unrelated-copilot", "tok-unused-copilot"));
    {
        let mut mock = mock.lock().unwrap();
        mock.server_errors.insert("tok-mixed-500".into());
        mock.failing.insert("tok-mixed-quota".into());
    }
    let (base, _) = spawn_app(store.clone(), 3_600_000).await;
    let response = post_model(&base, "gpt-5.5", None).await;
    let body: serde_json::Value = response.json().await.unwrap();
    {
        let mut mock = mock.lock().unwrap();
        mock.server_errors.remove("tok-mixed-500");
        mock.failing.remove("tok-mixed-quota");
    }
    assert_eq!(body["error"]["code"], "usage_limit_reached");
    assert_eq!(
        store.get_account("a-transient").unwrap().status,
        AccountStatus::Healthy
    );
    let rows = wait_for_rows(&store, 2).await;
    assert_eq!(
        rows.iter()
            .filter(|row| row.account_id == "a-transient")
            .count(),
        1
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_network_failure_is_pool_exhausted_not_quota_or_missing_configuration() {
    let mock = mock_upstream();
    for cooling_spare in [false, true] {
        let store = Arc::new(Store::in_memory().unwrap());
        store.set_catalog(BackendId::Copilot, &[model("m")]);
        let token = if cooling_spare {
            "tok-network-cooling"
        } else {
            "tok-network-unrelated"
        };
        store.upsert_account(&copilot_account("a-network", token));
        if cooling_spare {
            store.set_catalog(BackendId::Codex, &[model("m")]);
            let mut spare = codex_account("b-cooling", "tok-unused-cooling");
            spare.status = AccountStatus::Cooling;
            spare.reset_at = now_ms() + 3_600_000;
            store.upsert_account(&spare);
        } else {
            store.upsert_account(&codex_account("unrelated-codex", "tok-unused-codex"));
        }
        let gate = Arc::new(ResponseGate::default());
        mock.lock()
            .unwrap()
            .gates
            .insert(token.into(), gate.clone());
        let client = reqwest::Client::builder()
            .timeout(std::time::Duration::from_millis(200))
            .build()
            .unwrap();
        let resets = Arc::new(underclass::resets::ResetManager::new(
            reqwest::Client::new(),
            "http://127.0.0.1:1".into(),
            false,
        ));
        let (base, _) = spawn_app_with_resets(store.clone(), 3_600_000, resets, client).await;
        let response = post_model(&base, "m", None).await;
        gate.release.notify_one();
        assert_eq!(response.status(), 503);
        assert_eq!(
            response.json::<serde_json::Value>().await.unwrap()["error"]["type"],
            "pool_exhausted"
        );
        assert_eq!(
            store.get_account("a-network").unwrap().status,
            AccountStatus::Healthy
        );
        assert_eq!(wait_for_rows(&store, 1).await[0].status, 0);
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_auth_retry_honors_disable_after_the_first_attempt() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Copilot, &[model("m")]);
    store.upsert_account(&copilot_account("revoked-retry", "tok-revoked-retry"));
    let resets = Arc::new(underclass::resets::ResetManager::new(
        reqwest::Client::new(),
        "http://127.0.0.1:1".into(),
        false,
    ));
    let (base, state) =
        spawn_app_with_resets(store.clone(), 400, resets, reqwest::Client::new()).await;
    {
        let mut mock = mock.lock().unwrap();
        mock.forbidden.insert("tok-revoked-retry".into(), 1);
        mock.disable_on_forbidden.insert(
            "tok-revoked-retry".into(),
            (state.clone(), "revoked-retry".into()),
        );
    }
    let response = post_model(&base, "m", None).await;
    assert_eq!(response.status(), 503);
    assert_eq!(
        store.get_account("revoked-retry").unwrap().status,
        AccountStatus::Disabled
    );
    let rows = wait_for_rows(&store, 1).await;
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].status, 403);
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_codex_unsupported_model_preserves_400_and_other_models() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-6-astra"), model("gpt-5.5")]);
    store.upsert_account(&codex_account("unsupported-a", "tok-unsupported-a"));
    store.upsert_account(&codex_account("unsupported-b", "tok-unsupported-b"));
    let (base, _) = spawn_app(store.clone(), 400).await;
    let response = post_model(&base, "gpt-6-astra", Some("unsupported-session")).await;
    assert_eq!(response.status(), 400);
    assert!(
        response
            .text()
            .await
            .unwrap()
            .contains("model is not supported")
    );
    let rows = wait_for_rows(&store, 2).await;
    assert_eq!(
        rows.iter()
            .map(|row| row.account_id.as_str())
            .collect::<BTreeSet<_>>(),
        BTreeSet::from(["unsupported-a", "unsupported-b"])
    );
    assert!(rows.iter().all(|row| row.status == 400));
    let response = post_model(&base, "gpt-5.5", Some("unsupported-session")).await;
    assert_eq!(response.status(), 200);
    response.text().await.unwrap();
    let response = post_model(&base, "gpt-6-astra", None).await;
    assert_eq!(
        response.status(),
        429,
        "only the refused model remains cooling"
    );
    assert!(
        store
            .list_accounts()
            .iter()
            .all(|account| account.status == AccountStatus::Healthy)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_codex_unsupported_model_tries_a_serving_account() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-6-astra")]);
    store.upsert_account(&codex_account("unsupported-first", "tok-unsupported-first"));
    store.upsert_account(&codex_account("working-second", "tok-working-second"));
    let (base, _) = spawn_app(store.clone(), 400).await;
    let response = post_model(&base, "gpt-6-astra", None).await;
    assert_eq!(response.status(), 200);
    assert_eq!(
        response.json::<serde_json::Value>().await.unwrap()["account"],
        "tok-working-second"
    );
    let rows = wait_for_rows(&store, 2).await;
    assert_eq!(
        rows.iter().map(|row| row.status).collect::<BTreeSet<_>>(),
        BTreeSet::from([200, 400])
    );
}

async fn post_claude(base: &str, model: &str) -> reqwest::Response {
    reqwest::Client::new()
        .post(format!("{base}/v1/messages"))
        .header("Authorization", "Bearer test-key")
        .header("x-app", "cli")
        .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
        .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
        .json(&serde_json::json!({
            "model": model,
            "max_tokens": 16,
            "system": [
                {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"},
                {"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."}
            ],
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send().await.unwrap()
}

#[derive(Default)]
struct ResetFixture {
    usage_reads: std::sync::atomic::AtomicUsize,
    consumed: std::sync::atomic::AtomicUsize,
}

async fn local_reset_fixture() -> (String, Arc<ResetFixture>) {
    async fn usage(State(state): State<Arc<ResetFixture>>) -> axum::Json<serde_json::Value> {
        use std::sync::atomic::Ordering::SeqCst;
        state.usage_reads.fetch_add(1, SeqCst);
        let allowed = state.consumed.load(SeqCst) > 0;
        axum::Json(serde_json::json!({
            "rate_limit": {
                "allowed": allowed,
                "limit_reached": !allowed,
                "primary_window": {
                    "used_percent": if allowed { 10 } else { 100 },
                    "reset_at": now_ms() / 1000 + 86400,
                    "limit_window_seconds": 604800
                }
            },
            "rate_limit_reset_credits": {"available_count": if allowed { 0 } else { 1 }}
        }))
    }
    async fn credits() -> axum::Json<serde_json::Value> {
        axum::Json(serde_json::json!({"credits": [{
            "id": "local-credit", "reset_type": "codex_rate_limits", "status": "available"
        }]}))
    }
    async fn consume(State(state): State<Arc<ResetFixture>>) -> axum::Json<serde_json::Value> {
        state
            .consumed
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        axum::Json(serde_json::json!({"code": "reset"}))
    }
    let state = Arc::new(ResetFixture::default());
    let app = axum::Router::new()
        .route("/wham/usage", axum::routing::get(usage))
        .route(
            "/wham/rate-limit-reset-credits",
            axum::routing::get(credits),
        )
        .route(
            "/wham/rate-limit-reset-credits/consume",
            axum::routing::post(consume),
        )
        .with_state(state.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    (format!("http://{addr}"), state)
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_non_codex_requests_never_spend_codex_reset_credits() {
    use std::sync::atomic::Ordering::SeqCst;
    mock_upstream();
    for claude_status in [AccountStatus::Healthy, AccountStatus::Cooling] {
        let store = Arc::new(Store::in_memory().unwrap());
        store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
        store.set_catalog(BackendId::Copilot, &[model("copilot-only")]);
        let mut codex = codex_account("reset-codex", "tok-reset-codex");
        codex.status = AccountStatus::Cooling;
        codex.reset_at = now_ms() + 3_600_000;
        store.upsert_account(&codex);
        let mut claude = account("reset-claude", BackendId::Claude, "claude-reset-gate");
        claude.status = claude_status;
        claude.reset_at = if claude_status == AccountStatus::Cooling {
            now_ms() + 3_600_000
        } else {
            0
        };
        store.upsert_account(&claude);
        store.upsert_account(&copilot_account("reset-copilot", "cop-reset-gate"));
        let (reset_url, fixture) = local_reset_fixture().await;
        let resets = Arc::new(underclass::resets::ResetManager::new(
            reqwest::Client::new(),
            reset_url,
            true,
        ));
        let (base, _) =
            spawn_app_with_resets(store.clone(), 400, resets, reqwest::Client::new()).await;

        let response = post_claude(&base, "claude-haiku-5-5").await;
        assert_eq!(
            response.status().as_u16(),
            if claude_status == AccountStatus::Healthy {
                200
            } else {
                429
            }
        );
        response.text().await.unwrap();
        let response = post_model(&base, "copilot-only", None).await;
        assert_eq!(response.status(), 200);
        response.text().await.unwrap();
        assert_eq!(
            fixture.usage_reads.load(SeqCst),
            0,
            "ineligible requests must not even poll Codex usage"
        );
        assert_eq!(fixture.consumed.load(SeqCst), 0);
        assert_eq!(
            store.get_account("reset-codex").unwrap().status,
            AccountStatus::Cooling
        );

        // Positive control: the same local credit is redeemable by an eligible OpenAI request.
        let response = post_model(&base, "gpt-5.5", None).await;
        assert_eq!(response.status(), 200);
        response.text().await.unwrap();
        assert_eq!(fixture.consumed.load(SeqCst), 1);
        assert_eq!(
            store.get_account("reset-codex").unwrap().status,
            AccountStatus::Healthy
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_inflight_quota_preserves_operator_disable() {
    let mock = mock_upstream();
    for backend in [BackendId::Codex, BackendId::Claude] {
        let store = Arc::new(Store::in_memory().unwrap());
        let token = if backend == BackendId::Codex {
            "tok-late-quota-disabled"
        } else {
            "claude-late-window-disabled"
        };
        let model_id = if backend == BackendId::Codex {
            "gpt-5.5"
        } else {
            "claude-haiku-5-5"
        };
        store.set_catalog(backend, &[model(model_id)]);
        store.upsert_account(&account("late-disabled", backend, token));
        let gate = Arc::new(ResponseGate::default());
        {
            let mut mock = mock.lock().unwrap();
            mock.gates.insert(token.into(), gate.clone());
        }
        let resets = Arc::new(underclass::resets::ResetManager::new(
            reqwest::Client::new(),
            "http://127.0.0.1:1".into(),
            false,
        ));
        let (base, state) =
            spawn_app_with_resets(store.clone(), 400, resets, reqwest::Client::new()).await;
        let pending_base = base.clone();
        let pending = tokio::spawn(async move {
            let response = if backend == BackendId::Codex {
                post_model(&pending_base, model_id, None).await
            } else {
                post_claude(&pending_base, model_id).await
            };
            let status = response.status();
            response.text().await.unwrap();
            status
        });
        tokio::time::timeout(std::time::Duration::from_secs(5), gate.entered.notified())
            .await
            .unwrap();
        let disabled = reqwest::Client::new()
            .post(format!("{base}/admin/api/accounts/late-disabled/disable"))
            .header("Authorization", "Bearer unused")
            .send()
            .await
            .unwrap();
        assert_eq!(disabled.status(), 204);
        assert_eq!(
            store.get_account("late-disabled").unwrap().status,
            AccountStatus::Disabled
        );
        gate.release.notify_one();
        let status = pending.await.unwrap();
        assert_eq!(
            status.as_u16(),
            if backend == BackendId::Codex {
                429
            } else {
                200
            }
        );
        assert_eq!(
            store.get_account("late-disabled").unwrap().status,
            AccountStatus::Disabled
        );
        {
            let mut pool = state.pool.lock().unwrap();
            assert_eq!(
                pool.account("late-disabled").unwrap().status,
                AccountStatus::Disabled
            );
            pool.sweep(now_ms() + 7_200_000);
            assert_eq!(
                pool.account("late-disabled").unwrap().status,
                AccountStatus::Disabled
            );
        }
        let response = if backend == BackendId::Codex {
            post_model(&base, model_id, None).await
        } else {
            post_claude(&base, model_id).await
        };
        assert_eq!(
            response.status(),
            503,
            "late quota must not readmit a disabled subscription"
        );
    }
}

/// `enable` is the operator's recovery lever. It must clear a stranded `auth_error` account, and it
/// must not silently discard an upstream quota deadline that `PoolCore::sweep` would honour.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_enable_clears_auth_error_but_preserves_quota_cooldown() {
    let _mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let m = model("m");
    store.set_catalog(BackendId::Codex, &[m.clone()]);
    store.set_catalog(BackendId::Copilot, &[m]);
    store.upsert_account(&copilot_account("acct-auth", "tok-auth"));
    store.upsert_account(&copilot_account("acct-cooling", "tok-cooling"));
    store.upsert_account(&copilot_account("acct-disabled", "tok-disabled"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;
    let http = reqwest::Client::new();

    let enable = |id: &str| {
        let http = http.clone();
        let base = base.clone();
        let id = id.to_string();
        async move {
            http.post(format!("{base}/admin/api/accounts/{id}/enable"))
                .header("Authorization", "Bearer unused")
                .send()
                .await
                .unwrap()
        }
    };

    assert_eq!(enable("no-such-account").await.status(), 404);

    // A stranded auth_error account is exactly the dead end this endpoint exists to undo.
    store.update_account_status("acct-auth", AccountStatus::AuthError, 0);
    assert_eq!(enable("acct-auth").await.status(), 204);
    let authed = store.get_account("acct-auth").unwrap();
    assert_eq!(authed.status, AccountStatus::Healthy);
    assert_eq!(authed.reset_at, 0);

    // An operator-set disable still clears.
    store.update_account_status("acct-disabled", AccountStatus::Disabled, 0);
    assert_eq!(enable("acct-disabled").await.status(), 204);
    assert_eq!(
        store.get_account("acct-disabled").unwrap().status,
        AccountStatus::Healthy
    );

    // A quota cooldown is upstream state, not an operator block: enabling must not wipe it,
    // otherwise the account is re-selected while still out of quota.
    let deadline = now_ms() + 3_600_000;
    store.update_account_status("acct-cooling", AccountStatus::Cooling, deadline);
    assert_eq!(enable("acct-cooling").await.status(), 204);
    let cooling = store.get_account("acct-cooling").unwrap();
    assert_eq!(cooling.status, AccountStatus::Cooling);
    assert_eq!(
        cooling.reset_at, deadline,
        "enable must preserve an upstream quota deadline"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_failed_manual_refresh_leaves_account_state_alone() {
    let _mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.upsert_account(&copilot_account("acct-copilot", "tok-copilot"));
    store.upsert_account(&opencode_go_account("acct-opencode-go", "oc_sk_go_secret"));
    // No stored refresh token makes the refresh fail before it reaches any issuer.
    let mut codex = codex_account("acct-codex", "tok-codex");
    codex.refresh_token = None;
    store.upsert_account(&codex);
    let deadline = now_ms() + 3_600_000;
    store.update_account_status("acct-codex", AccountStatus::Cooling, deadline);
    let (base, _logs) = spawn_app(store.clone(), 400).await;
    let http = reqwest::Client::new();

    let refresh = |id: &str| {
        let http = http.clone();
        let base = base.clone();
        let id = id.to_string();
        async move {
            let response = http
                .post(format!("{base}/admin/api/accounts/{id}/refresh"))
                .header("Authorization", "Bearer unused")
                .send()
                .await
                .unwrap();
            let status = response.status().as_u16();
            let body: serde_json::Value = response.json().await.unwrap_or_default();
            (status, body)
        }
    };

    let (status, body) = refresh("no-such-account").await;
    assert_eq!(status, 404);
    assert_eq!(body["error"], "unknown_account");

    // A Copilot token is never exchanged, so a "refresh" would prove nothing about it.
    store.update_account_status("acct-copilot", AccountStatus::AuthError, 0);
    let (status, body) = refresh("acct-copilot").await;
    assert_eq!(status, 409);
    assert_eq!(body["error"], "not_refreshable");
    assert_eq!(
        store.get_account("acct-copilot").unwrap().status,
        AccountStatus::AuthError
    );

    // Nor is an OpenCode Go key: a no-op "refresh" must not readmit a revoked key.
    store.update_account_status("acct-opencode-go", AccountStatus::AuthError, 0);
    let (status, body) = refresh("acct-opencode-go").await;
    assert_eq!(status, 409);
    assert_eq!(body["error"], "not_refreshable");
    assert_eq!(
        store.get_account("acct-opencode-go").unwrap().status,
        AccountStatus::AuthError
    );

    let (status, body) = refresh("acct-codex").await;
    assert_eq!(status, 502);
    assert_eq!(body["error"], "refresh_failed");
    let after = store.get_account("acct-codex").unwrap();
    assert_eq!(after.status, AccountStatus::Cooling);
    assert_eq!(
        after.reset_at, deadline,
        "a failed refresh must keep the quota deadline"
    );
}

async fn wait_for_rows(store: &Store, count: usize) -> Vec<underclass::store::UsageRecord> {
    for _ in 0..100 {
        let rows = store.usage_records(&Default::default()).unwrap();
        if rows.len() >= count {
            return rows;
        }
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
    }
    store.usage_records(&Default::default()).unwrap()
}

async fn post_stream(base: &str, key: &str) -> (u16, String) {
    let response = reqwest::Client::new()
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "gpt-5.5", "input": "hi", "stream": true, "prompt_cache_key": key}))
        .send()
        .await
        .unwrap();
    let status = response.status().as_u16();
    (status, response.text().await.unwrap())
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_overload_before_output_fails_over_to_another_account() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    // `fo-a` sorts first, so a new sticky key binds to the overloaded account.
    store.upsert_account(&codex_account("fo-a", "tok-ovl-fo-a"));
    store.upsert_account(&codex_account("fo-b", "tok-fo-b"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let (status, body) = post_stream(&base, "failover-session").await;
    assert_eq!(status, 200);
    assert!(
        body.contains("hello from tok-fo-b"),
        "served by the healthy account: {body}"
    );
    assert!(
        !body.contains("server_is_overloaded"),
        "the discarded attempt never reaches the client"
    );

    let rows = wait_for_rows(&store, 2).await;
    let failed = rows
        .iter()
        .find(|r| r.account_id == "fo-a")
        .expect("overloaded attempt recorded");
    assert_eq!(failed.stream_outcome.as_deref(), Some("failed"));
    assert_eq!(failed.error_code.as_deref(), Some("server_is_overloaded"));
    assert_eq!(failed.saw_output, Some(false));
    let served = rows
        .iter()
        .find(|r| r.account_id == "fo-b")
        .expect("retry recorded");
    assert_eq!(
        served.request_id, failed.request_id,
        "one client request, two attempts"
    );

    // The session was rebound, so the next turn goes straight to the healthy account.
    let (_, body) = post_stream(&base, "failover-session").await;
    assert!(body.contains("hello from tok-fo-b"));
    assert_eq!(
        wait_for_rows(&store, 3).await.len(),
        3,
        "no second overloaded attempt"
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_overload_on_every_account_replays_upstream_error() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    store.upsert_account(&codex_account("all-a", "tok-ovl-all-a"));
    store.upsert_account(&codex_account("all-b", "tok-ovl-all-b"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let (status, body) = post_stream(&base, "doomed-session").await;
    assert_eq!(status, 200, "the upstream status is preserved");
    assert!(
        body.contains("server_is_overloaded"),
        "the client sees the upstream error: {body}"
    );
    let rows = wait_for_rows(&store, 2).await;
    let accounts: BTreeSet<_> = rows.iter().map(|r| r.account_id.as_str()).collect();
    assert_eq!(
        accounts,
        BTreeSet::from(["all-a", "all-b"]),
        "each account tried once"
    );
    for account in ["all-a", "all-b"] {
        let healthy = store
            .list_accounts()
            .into_iter()
            .find(|a| a.id == account)
            .unwrap()
            .status;
        assert_eq!(
            healthy,
            AccountStatus::Healthy,
            "an overload must not cool the account"
        );
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn e2e_overload_after_output_passes_through() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-5.5")]);
    store.upsert_account(&codex_account("late-a", "tok-late-ovl-late-a"));
    store.upsert_account(&codex_account("late-b", "tok-late-b"));
    let (base, _logs) = spawn_app(store.clone(), 400).await;

    let (status, body) = post_stream(&base, "late-session").await;
    assert_eq!(status, 200);
    assert!(
        body.contains("partial") && body.contains("server_is_overloaded"),
        "{body}"
    );
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    let rows = wait_for_rows(&store, 1).await;
    assert_eq!(
        rows.len(),
        1,
        "output already reached the client, so no retry"
    );
    assert_eq!(rows[0].saw_output, Some(true));
}

/// The Anthropic surface serves only official Claude Code clients, forwards their headers and
/// body verbatim, and spends the pooled account's credential instead of the client's own.
#[tokio::test]
async fn e2e_anthropic_surface_serves_claude_code_clients_only() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let mut claude = account("claude-1", BackendId::Claude, "claude-token-1");
    claude.refresh_token = Some("claude-refresh-1".into());
    store.upsert_account(&claude);
    let (base, _logs) = spawn_app(store, 60_000).await;

    // A client that is not Claude Code is rejected before a pooled credential is spent.
    let foreign = reqwest::Client::new()
        .post(format!("{base}/v1/messages"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(
        foreign.status(),
        403,
        "only Claude Code clients are admitted"
    );
    let spent = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|token| token == "claude-token-1");
    assert!(
        !spent,
        "a rejected client must not spend a pooled credential"
    );

    // Claude Code traffic travels upstream with the pooled credential and the client's own
    // headers and body.
    let response = reqwest::Client::new()
        .post(format!("{base}/v1/messages?beta=true"))
        .header("Authorization", "Bearer test-key")
        .header("x-app", "cli")
        .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
        .header(
            "anthropic-beta",
            "oauth-2025-04-20,claude-code-20250219",
        )
        .header("x-claude-code-session-id", "sess-claude")
        .json(&serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "system": [
                {"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"},
                {"type": "text", "text": "You are a Claude agent, built on Anthropic's Claude Agent SDK."}
            ],
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(
        body["account"], "claude-token-1",
        "the pooled credential replaces the client's own"
    );
    assert_eq!(body["app"], "cli", "client headers travel upstream");
    assert_eq!(body["session"], "sess-claude");
    assert!(
        body["beta"].as_str().unwrap().contains("oauth-2025-04-20"),
        "the oauth beta is present: {}",
        body["beta"]
    );
    assert_eq!(
        body["body"]["system"][0]["text"],
        "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;",
        "the request body travels upstream unchanged"
    );
}

/// A Claude Code subscription window that is exhausted cools the account until the window
/// resets, and the next Claude account serves the request.
#[tokio::test]
async fn e2e_anthropic_window_quota_cools_the_account() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    for id in ["claude-1", "claude-2"] {
        let token = if id == "claude-1" {
            "claude-quota-1".to_string()
        } else {
            format!("{id}-token")
        };
        let mut claude = account(id, BackendId::Claude, &token);
        claude.refresh_token = Some(format!("{id}-refresh"));
        store.upsert_account(&claude);
    }
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;

    let request = || async {
        reqwest::Client::new()
            .post(format!("{base}/v1/messages"))
            .header("Authorization", "Bearer test-key")
            .header("x-app", "cli")
            .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
            .header(
                "anthropic-beta",
                "oauth-2025-04-20,claude-code-20250219",
            )
            .json(&serde_json::json!({
                "model": "claude-haiku-5-5",
                "max_tokens": 16,
                "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"}],
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap()
    };

    let first = request().await;
    assert_eq!(
        first.status(),
        200,
        "the second Claude account serves the request"
    );
    let served_healthy = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|token| token == "claude-2-token");
    assert!(served_healthy, "the healthy account served the request");

    // The exhausted account is cooling until the window reset the upstream reported.
    let accounts = store.list_accounts();
    let cooling = accounts
        .iter()
        .find(|a| a.id == "claude-1")
        .expect("the exhausted account");
    assert_eq!(cooling.status, AccountStatus::Cooling);
    assert!(
        cooling.reset_at > now_ms(),
        "the cooldown follows the window reset"
    );
}

/// A model-scoped rejection cools that model on the account; the account keeps serving its
/// other models.
#[tokio::test]
async fn e2e_anthropic_model_scoped_limit_leaves_other_models_alone() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let mut claude = account("claude-1", BackendId::Claude, "claude-model-quota-1");
    claude.refresh_token = Some("claude-refresh-1".into());
    store.upsert_account(&claude);
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;

    let request = |model: &'static str| {
        let base = base.clone();
        async move {
            reqwest::Client::new()
            .post(format!("{base}/v1/messages"))
            .header("Authorization", "Bearer test-key")
            .header("x-app", "cli")
            .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
            .header(
                "anthropic-beta",
                "oauth-2025-04-20,claude-code-20250219",
            )
            .json(&serde_json::json!({
                "model": model,
                "max_tokens": 16,
                "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"}],
                "messages": [{"role": "user", "content": "hi"}]
            }))
            .send()
            .await
            .unwrap()
        }
    };

    let refused = request("claude-opus-5-5").await;
    assert_eq!(
        refused.status(),
        429,
        "the refused model is reported to the client"
    );

    // The account is not cooling as a whole: another model still reaches it.
    let accounts = store.list_accounts();
    let account = accounts.first().expect("the account");
    assert_ne!(
        account.status,
        AccountStatus::Cooling,
        "a model-scoped limit must not cool the account"
    );

    let other = request("claude-sonnet-5-5").await;
    assert_eq!(
        other.status(),
        200,
        "the account still serves its other models"
    );
    let served = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|t| t == "claude-model-quota-1");
    assert!(served, "the account served the other model");
}

/// The root-level `/messages` alias serves the same Anthropic surface as `/v1/messages`.
#[tokio::test]
async fn e2e_anthropic_messages_alias_serves_the_same_surface() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    let mut claude = account("claude-1", BackendId::Claude, "claude-alias-token");
    claude.refresh_token = Some("claude-refresh-1".into());
    store.upsert_account(&claude);
    let (base, _logs) = spawn_app(store, 60_000).await;

    let response = reqwest::Client::new()
        .post(format!("{base}/messages"))
        .header("Authorization", "Bearer test-key")
        .header("x-app", "cli")
        .header("user-agent", "claude-cli/2.1.304 (external, sdk-cli)")
        .header("anthropic-beta", "oauth-2025-04-20,claude-code-20250219")
        .json(&serde_json::json!({
            "model": "claude-haiku-5-5",
            "max_tokens": 16,
            "system": [{"type": "text", "text": "x-anthropic-billing-header: cc_version=2.1.304.c61; cc_entrypoint=sdk-cli;"}],
            "messages": [{"role": "user", "content": "hi"}]
        }))
        .send()
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    let body: serde_json::Value = response.json().await.unwrap();
    assert_eq!(body["account"], "claude-alias-token");
    let served = mock
        .lock()
        .unwrap()
        .served_by
        .iter()
        .any(|token| token == "claude-alias-token");
    assert!(served, "the alias reached the upstream");
}

/// OpenCode Go models are addressed by their namespaced catalog id. They reach the gateway's
/// OpenAI API under their own id, with the pooled key, underclass's user agent and the session
/// header, and never take over a Codex model that shares their upstream id.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_opencode_go_serves_its_namespaced_models() {
    mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.upsert_account(&codex_account(
        "go-namespace-codex",
        "tok-go-namespace-codex",
    ));
    store.upsert_account(&opencode_go_account("go-namespace-go", "go-key-namespace"));
    store.set_catalog(
        BackendId::Codex,
        &[ModelInfo {
            context: 272_000,
            ..model("gpt-6-luna")
        }],
    );
    store.set_catalog(
        BackendId::OpencodeGo,
        &[
            opencode_go_model("kimi-k3", 1_048_576),
            opencode_go_model("gpt-6-luna", 1_050_000),
        ],
    );
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;
    let client = reqwest::Client::new();

    let go: serde_json::Value = client
        .post(format!("{base}/v1/chat/completions"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({
            "model": "opencode-go/kimi-k3",
            "messages": [{"role": "user", "content": "hi"}],
            "prompt_cache_key": "sess-go"
        }))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(go["account"], "go-key-namespace");
    assert_eq!(go["path"], "/openai/v1/chat/completions");
    assert_eq!(go["model"], "kimi-k3");
    assert_eq!(go["session"], "sess-go");
    assert!(
        go["user_agent"]
            .as_str()
            .unwrap()
            .starts_with("underclass/")
    );

    let codex: serde_json::Value = client
        .post(format!("{base}/v1/responses"))
        .header("Authorization", "Bearer test-key")
        .json(&serde_json::json!({"model": "gpt-6-luna", "input": "hi"}))
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    assert_eq!(codex["account"], "tok-go-namespace-codex");

    let models: serde_json::Value = client
        .get(format!("{base}/v1/models"))
        .header("Authorization", "Bearer test-key")
        .send()
        .await
        .unwrap()
        .json()
        .await
        .unwrap();
    let owner = |id: &str| {
        models["data"]
            .as_array()
            .unwrap()
            .iter()
            .find(|m| m["id"] == id)
            .map(|m| m["owned_by"].clone())
    };
    assert_eq!(
        owner("gpt-6-luna"),
        Some(serde_json::json!("underclass-codex"))
    );
    assert_eq!(
        owner("opencode-go/gpt-6-luna"),
        Some(serde_json::json!("underclass-opencode-go"))
    );
    assert_eq!(
        owner("opencode-go/kimi-k3"),
        Some(serde_json::json!("underclass-opencode-go"))
    );
}

/// A spent OpenCode Go allowance cools only the refused model on that account, until the
/// gateway's Retry-After. The request fails over to another Go account even when its session is
/// bound to the spent one, the cooled model is not retried on the spent account, and the spent
/// account keeps serving the free model. A keyless request still carries a session.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_opencode_go_spent_allowance_cools_only_the_refused_model() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    // Account ids sort so the spent account is selected first.
    store.upsert_account(&opencode_go_account("go-spent-1", "go-quota-spent"));
    store.upsert_account(&opencode_go_account("go-spent-2", "go-key-spare"));
    store.set_catalog(
        BackendId::OpencodeGo,
        &[
            opencode_go_model("kimi-k3", 1_048_576),
            opencode_go_model("beam-free", 1_048_576),
        ],
    );
    let (base, _logs) = spawn_app(store.clone(), 60_000).await;
    let client = reqwest::Client::new();
    let ask = |model: &str, key: Option<&str>| {
        let mut body = serde_json::json!({
            "model": model,
            "messages": [{"role": "user", "content": "hi"}]
        });
        if let Some(key) = key {
            body["prompt_cache_key"] = serde_json::Value::String(key.to_string());
        }
        client
            .post(format!("{base}/v1/chat/completions"))
            .header("Authorization", "Bearer test-key")
            .json(&body)
            .send()
    };
    let served = |response: reqwest::Response| async move {
        assert_eq!(response.status(), 200);
        response.json::<serde_json::Value>().await.unwrap()
    };

    let first = served(
        ask("opencode-go/kimi-k3", Some("sess-spent"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(first["account"], "go-key-spare");
    assert_eq!(first["session"], "sess-spent");
    let free = served(ask("opencode-go/beam-free", None).await.unwrap()).await;
    assert_eq!(free["account"], "go-quota-spent");
    assert!(
        free["session"].as_str().unwrap().starts_with("underclass-"),
        "a keyless request carries a derived session"
    );
    let again = served(
        ask("opencode-go/kimi-k3", Some("sess-spent"))
            .await
            .unwrap(),
    )
    .await;
    assert_eq!(again["account"], "go-key-spare");
    let refusals = mock
        .lock()
        .unwrap()
        .fourtwonined
        .iter()
        .filter(|bearer| *bearer == "go-quota-spent")
        .count();
    assert_eq!(
        refusals, 1,
        "the cooled model was retried on the spent account"
    );
    assert_eq!(
        store.get_account("go-spent-1").unwrap().status,
        AccountStatus::Healthy
    );
}

/// Reproduces the 2026-12-06 production incident: four concurrent Codex requests all hit 401 on an
/// expired token while the upstream invalidates any prior token as soon as a newer one is minted.
/// Only one OAuth refresh may run; the waiting requests must reuse the rotated token and all four
/// must succeed with the account staying Healthy.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_concurrent_401_deduplicates_codex_refresh_and_stays_healthy() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-6.2-sol")]);
    let mut acct = codex_account("codex-herd", "strict-herd-v1");
    acct.refresh_token = Some("rf-herd-1".into());
    store.upsert_account(&acct);

    {
        let mut m = mock.lock().unwrap();
        m.strict_active_tokens
            .insert("strict-herd-".into(), "strict-herd-expired".into());
        m.barriers.insert(
            "strict-herd-v1".into(),
            Arc::new(tokio::sync::Barrier::new(4)),
        );
        m.oauth_delay_ms.insert("rf-herd-1".into(), 60);
        m.oauth_rotations.insert(
            "rf-herd-1".into(),
            VecDeque::from([Ok(("strict-herd-v2".into(), "rf-herd-2".into()))]),
        );
        m.oauth_rotations.insert(
            "rf-herd-2".into(),
            VecDeque::from([Ok(("strict-herd-v3".into(), "rf-herd-3".into()))]),
        );
        m.oauth_rotations.insert(
            "rf-herd-3".into(),
            VecDeque::from([Ok(("strict-herd-v4".into(), "rf-herd-4".into()))]),
        );
    }

    let (base, _) = spawn_app(store.clone(), 400).await;
    let mut handles = Vec::new();
    for i in 0..4 {
        let base = base.clone();
        handles.push(tokio::spawn(async move {
            let resp = post_model(&base, "gpt-6.2-sol", Some(&format!("herd-{i}"))).await;
            let status = resp.status();
            let body = resp.text().await.unwrap();
            (status, body)
        }));
    }
    for handle in handles {
        let (status, body) = handle.await.unwrap();
        assert_eq!(status, 200, "concurrent 401 retry must succeed: {body}");
        assert!(
            body.contains("strict-herd-v2"),
            "all four retries must use the single rotated token v2, got: {body}"
        );
    }

    let m = mock.lock().unwrap();
    assert_eq!(
        m.oauth_calls.get("rf-herd-1").copied().unwrap_or(0),
        1,
        "exactly one OAuth refresh must run for the first token"
    );
    assert_eq!(
        m.oauth_calls.get("rf-herd-2").copied().unwrap_or(0),
        0,
        "waiting 401 handlers must NOT trigger a second rotation"
    );
    assert_eq!(
        m.strict_active_tokens
            .get("strict-herd-")
            .map(String::as_str),
        Some("strict-herd-v2")
    );
    drop(m);

    let saved = store.get_account("codex-herd").unwrap();
    assert_eq!(saved.status, AccountStatus::Healthy);
    assert_eq!(saved.access_token.as_deref(), Some("strict-herd-v2"));
    assert_eq!(saved.refresh_token.as_deref(), Some("rf-herd-2"));
}

/// Concurrent requests arriving while a Codex token is within the proactive refresh margin must
/// trigger exactly one OAuth rotation instead of rotating N times back to back.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_concurrent_proactive_refresh_deduplicates_rotation() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-6.2-sol")]);
    let mut acct = codex_account("codex-proactive", "strict-pro-v1");
    acct.refresh_token = Some("rf-pro-1".into());
    // Inside PROACTIVE_REFRESH_MARGIN_MS so every concurrent request takes the refresh path.
    acct.expires_at = now_ms() + 1_000;
    store.upsert_account(&acct);

    {
        let mut m = mock.lock().unwrap();
        m.strict_active_tokens
            .insert("strict-pro-".into(), "strict-pro-v1".into());
        m.oauth_delay_ms.insert("rf-pro-1".into(), 60);
        m.oauth_rotations.insert(
            "rf-pro-1".into(),
            VecDeque::from([Ok(("strict-pro-v2".into(), "rf-pro-2".into()))]),
        );
        m.oauth_rotations.insert(
            "rf-pro-2".into(),
            VecDeque::from([Ok(("strict-pro-v3".into(), "rf-pro-3".into()))]),
        );
    }

    let (base, _) = spawn_app(store.clone(), 400).await;
    let mut handles = Vec::new();
    for i in 0..4 {
        let base = base.clone();
        handles.push(tokio::spawn(async move {
            let resp = post_model(&base, "gpt-6.2-sol", Some(&format!("pro-{i}"))).await;
            let status = resp.status();
            let body = resp.text().await.unwrap();
            (status, body)
        }));
    }
    for handle in handles {
        let (status, body) = handle.await.unwrap();
        assert_eq!(status, 200, "proactive refresh request must succeed: {body}");
        assert!(body.contains("strict-pro-v2"), "got: {body}");
    }

    let m = mock.lock().unwrap();
    assert_eq!(m.oauth_calls.get("rf-pro-1").copied().unwrap_or(0), 1);
    assert_eq!(m.oauth_calls.get("rf-pro-2").copied().unwrap_or(0), 0);
    drop(m);

    assert_eq!(
        store.get_account("codex-proactive").unwrap().status,
        AccountStatus::Healthy
    );
}

/// If a request's post-refresh retry gets a 401 because a scheduled/manual rotation already
/// replaced its token in flight, the stale rejection must not mark the account `AuthError`.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_superseded_token_rejection_does_not_mark_auth_error() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-6.2-sol")]);
    let mut acct = codex_account("codex-superseded", "strict-sup-v1");
    acct.refresh_token = Some("rf-sup-1".into());
    store.upsert_account(&acct);

    let gate = Arc::new(ResponseGate::default());
    {
        let mut m = mock.lock().unwrap();
        m.strict_active_tokens
            .insert("strict-sup-".into(), "strict-sup-expired".into());
        m.oauth_rotations.insert(
            "rf-sup-1".into(),
            VecDeque::from([Ok(("strict-sup-v2".into(), "rf-sup-2".into()))]),
        );
        m.oauth_rotations.insert(
            "rf-sup-2".into(),
            VecDeque::from([Ok(("strict-sup-v3".into(), "rf-sup-3".into()))]),
        );
        m.gates.insert("strict-sup-v2".into(), gate.clone());
    }

    let resets = Arc::new(underclass::resets::ResetManager::new(
        reqwest::Client::new(),
        "http://127.0.0.1:1".to_string(),
        false,
    ));
    let (base, state) =
        spawn_app_with_resets(store.clone(), 400, resets, reqwest::Client::new()).await;

    let base_req = base.clone();
    let req_task = tokio::spawn(async move { post_model(&base_req, "gpt-6.2-sol", None).await });

    // Wait until the post-refresh retry is in flight with v2, then simulate scheduled rotation v2 -> v3.
    gate.entered.notified().await;
    let rotated = state
        .tokens
        .force_refresh("codex-superseded")
        .await
        .expect("scheduled rotation must succeed");
    assert_eq!(rotated, "strict-sup-v3");
    gate.release.notify_one();

    let resp = req_task.await.unwrap();
    assert_eq!(
        resp.status(),
        401,
        "stale retry still surfaces upstream 401 when no spare exists"
    );

    // Crucial invariant: the account MUST remain Healthy with v3, NOT poisoned to AuthError.
    let saved = store.get_account("codex-superseded").unwrap();
    assert_eq!(
        saved.status,
        AccountStatus::Healthy,
        "a 401 on a superseded token must never strand the account in auth_error"
    );
    assert_eq!(saved.access_token.as_deref(), Some("strict-sup-v3"));

    // Next request must immediately succeed with v3.
    let follow_up = post_model(&base, "gpt-6.2-sol", None).await;
    assert_eq!(follow_up.status(), 200);
    assert!(follow_up.text().await.unwrap().contains("strict-sup-v3"));
}

/// A transient 503 from the OAuth issuer during a 401 refresh must fail over without poisoning
/// the account into `AuthError`.
#[tokio::test(flavor = "multi_thread")]
async fn e2e_transient_issuer_503_does_not_mark_auth_error() {
    let mock = mock_upstream();
    let store = Arc::new(Store::in_memory().unwrap());
    store.set_catalog(BackendId::Codex, &[model("gpt-6.2-sol")]);
    let mut acct = codex_account("codex-transient-oauth", "strict-tr-v1");
    acct.refresh_token = Some("rf-tr-1".into());
    store.upsert_account(&acct);

    {
        let mut m = mock.lock().unwrap();
        m.strict_active_tokens
            .insert("strict-tr-".into(), "strict-tr-expired".into());
        m.oauth_rotations.insert(
            "rf-tr-1".into(),
            VecDeque::from([Err(503), Ok(("strict-tr-v2".into(), "rf-tr-2".into()))]),
        );
    }

    let (base, _) = spawn_app(store.clone(), 400).await;
    let first = post_model(&base, "gpt-6.2-sol", None).await;
    assert_eq!(first.status(), 401);
    assert_eq!(
        store.get_account("codex-transient-oauth").unwrap().status,
        AccountStatus::Healthy,
        "transient issuer 503 must not mark the account auth_error"
    );

    // Once the issuer recovers, the next request refreshes and succeeds automatically.
    let second = post_model(&base, "gpt-6.2-sol", None).await;
    assert_eq!(second.status(), 200);
    assert!(second.text().await.unwrap().contains("strict-tr-v2"));
    assert_eq!(
        store.get_account("codex-transient-oauth").unwrap().status,
        AccountStatus::Healthy
    );
}
