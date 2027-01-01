use crate::{AccessEvent, Error, Result};
use percent_encoding::{AsciiSet, NON_ALPHANUMERIC, utf8_percent_encode};
use reqwest::{Method, RequestBuilder, Response, header::CONTENT_TYPE};
use serde_json::{Value, json};
use std::time::Duration;
use tokio::time::Instant;
use zeroize::Zeroizing;

pub(crate) const WHY_HEADER: &str = "X-KeyKnock-Why";
pub(crate) const PROGRAM_HEADER: &str = "X-KeyKnock-Program";
pub(crate) const FOLDER_HEADER: &str = "X-KeyKnock-Folder";
/// Marks a request KeyKnock makes after the owner allowed it.
pub(crate) const CHANGE_HEADER: &str = "X-KeyKnock-Change";

pub(crate) const PLAIN: &AsciiSet = &NON_ALPHANUMERIC.remove(b'-').remove(b'_').remove(b'.').remove(b'~');

/// The few OpenBao API calls KeyKnock needs.
#[derive(Clone)]
pub struct BaoClient {
    http: reqwest::Client,
    address: String,
    pub token: Option<Zeroizing<String>>,
    /// For the history, like `program` and `folder`: said by the program, not checked.
    pub why: String,
    pub program: String,
    pub folder: String,
    pub(crate) change: String,
}

impl BaoClient {
    pub fn new(address: impl Into<String>) -> BaoClient {
        // no proxy: the address is always this computer
        let http = reqwest::Client::builder().no_proxy().timeout(Duration::from_secs(300)).build().expect("an HTTP client without TLS");
        BaoClient { http, address: address.into(), token: None, why: String::new(), program: String::new(), folder: String::new(), change: String::new() }
    }

    /// A request of KeyKnock itself.
    pub(crate) fn of_keyknock(address: String, why: &str) -> BaoClient {
        BaoClient { program: "KeyKnock".into(), why: why.into(), ..BaoClient::new(address) }
    }

    /// A client whose requests say for whom they are.
    pub(crate) fn for_order(address: String, order: &AccessEvent) -> BaoClient {
        BaoClient { why: order.why.clone(), program: order.program.clone(), folder: order.folder.clone(), ..BaoClient::new(address) }
    }

    fn request(&self, method: Method, path: &str) -> RequestBuilder {
        let mut request = self.http.request(method, format!("{}/v1/{path}", self.address));
        if let Some(token) = &self.token {
            request = request.header("X-Vault-Token", token.as_str());
        }
        // header values must be ASCII, so the text travels percent-encoded
        for (name, value) in [(WHY_HEADER, &self.why), (PROGRAM_HEADER, &self.program), (FOLDER_HEADER, &self.folder), (CHANGE_HEADER, &self.change)] {
            if !value.is_empty() {
                request = request.header(name, utf8_percent_encode(value, PLAIN).to_string());
            }
        }
        request
    }

    /// The status and the answer, `null` when it is empty or no JSON.
    pub async fn send(&self, method: Method, path: &str, body: Option<&Value>) -> Result<(u16, Value)> {
        let mut request = self.request(method.clone(), path);
        if let Some(body) = body {
            let kind = if method == Method::PATCH { "application/merge-patch+json" } else { "application/json" };
            request = request.header(CONTENT_TYPE, kind).body(body.to_string());
        }
        let response = request.send().await?;
        let status = response.status().as_u16();
        Ok((status, serde_json::from_slice(&response.bytes().await?).unwrap_or_default()))
    }

    /// Fails unless the request succeeded. The message never contains the sent values.
    pub async fn must(&self, method: Method, path: &str, body: Option<&Value>) -> Result<Value> {
        let (status, answer) = self.send(method.clone(), path, body).await?;
        if status < 300 {
            return Ok(answer);
        }
        let errors: Vec<_> = answer["errors"].as_array().into_iter().flatten().filter_map(|e| e.as_str()).map(str::trim).collect();
        Err(Error::Bao { status, message: format!("{method} {path}: {status} {}", errors.join("; ")) })
    }

    pub async fn get(&self, path: &str) -> Result<Value> {
        self.must(Method::GET, path, None).await
    }

    pub async fn post(&self, path: &str, body: Value) -> Result<Value> {
        self.must(Method::POST, path, Some(&body)).await
    }

    /// The whole answer, such as a snapshot.
    pub(crate) async fn download(&self, path: &str) -> Result<Vec<u8>> {
        Ok(succeeded(self.request(Method::GET, path).send().await?, path).await?.bytes().await?.into())
    }

    pub(crate) async fn upload(&self, path: &str, body: Vec<u8>) -> Result<()> {
        succeeded(self.request(Method::POST, path).body(body).send().await?, path).await.map(drop)
    }

    pub async fn login(&mut self, user: &str, password: &str) -> Result<()> {
        self.token = None;
        let answer = self.post(&login_path(user), json!({ "password": password })).await?;
        self.token = Some(Zeroizing::new(answer["auth"]["client_token"].as_str().ok_or(Error::State("OpenBao returned no token".into()))?.into()));
        Ok(())
    }

    /// Ends the login. Without an answer it ends by itself later.
    pub(crate) async fn logout(&mut self) {
        let _ = self.post("auth/token/revoke-self", json!({})).await;
        self.token = None;
    }

    /// A login for somebody else: OpenBao keeps the token and gives it once, for this text.
    pub(crate) async fn login_once(&self, user: &str, password: &str, valid: Duration) -> Result<String> {
        let path = login_path(user);
        let request = self.request(Method::POST, &path).header("X-Vault-Wrap-TTL", format!("{}s", valid.as_secs())).json(&json!({ "password": password }));
        let answer: Value = succeeded(request.send().await?, &path).await?.json().await?;
        answer["wrap_info"]["token"].as_str().map(str::to_owned).ok_or(Error::State("OpenBao returned no link".into()))
    }

    /// 501 not initialized, 503 sealed, 200 ready, 0 no connection.
    pub async fn health(&self) -> u16 {
        self.http.get(format!("{}/v1/sys/health", self.address)).send().await.map_or(0, |r| r.status().as_u16())
    }

    /// `false`: OpenBao took the request and gave no answer. Not sys/health, which goes on answering while everything else hangs.
    /// This path is not audited, so it does not wait for the owner's answer to a question. No connection counts as an answer: the process ended.
    pub async fn answers(&self, limit: Duration) -> bool {
        tokio::time::timeout(limit, self.http.get(format!("{}/v1/sys/seal-status", self.address)).send()).await.is_ok()
    }

    /// The same for a login of an account that does not exist. OpenBao has to look into its database for it, where a hang can be that
    /// [`BaoClient::answers`] does not see. Audited, so KeyKnock has to be there.
    pub(crate) async fn answers_login(&self, nobody: &str, limit: Duration) -> bool {
        tokio::time::timeout(limit, self.send(Method::POST, &login_path(nobody), Some(&json!({ "password": "none" })))).await.is_ok()
    }

    pub async fn wait_for(&self, health: &[u16]) -> Result<()> {
        let end = Instant::now() + Duration::from_secs(60);
        loop {
            // a process that hangs takes the request and never answers
            let last = tokio::time::timeout_at(end, self.health()).await.unwrap_or(0);
            if health.contains(&last) {
                return Ok(());
            }
            if Instant::now() >= end {
                return Err(Error::State(format!("OpenBao did not become ready (health {last})")));
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }
}

pub(crate) fn login_path(user: &str) -> String {
    format!("auth/userpass/login/{}", utf8_percent_encode(user, PLAIN))
}

async fn succeeded(response: Response, path: &str) -> Result<Response> {
    let status = response.status().as_u16();
    if status < 300 { Ok(response) } else { Err(Error::Bao { status, message: format!("{path}: {status}") }) }
}
