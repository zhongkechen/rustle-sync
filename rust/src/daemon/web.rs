// SPDX-License-Identifier: MPL-2.0

use std::collections::BTreeMap;
use std::fs;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use crate::management_http::{Header, Method, Request, Response};
use anyhow::{ensure, Context, Result};
use data_encoding::BASE64;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

use crate::crypto::{random, ShareKey};

use super::{
    container_unauthenticated_management, decode_query, loopback_host, reply, route_request, Node,
    NotFound, RequestError, WebUi,
};

const POLICY: &str = "default-src 'none'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub(super) struct Management {
    pub(super) config: WebUi,
    pub(super) container: bool,
    cookie: String,
    sessions: Mutex<BTreeMap<String, (String, Instant, bool)>>,
    diagnostic_cursors: Mutex<BTreeMap<String, u64>>,
}

impl Management {
    pub(super) fn new(mut config: WebUi) -> Result<Self> {
        ensure!(
            config
                .api_key
                .as_deref()
                .is_none_or(|key| !key.trim().is_empty()),
            "Management API key must not be blank"
        );
        if config.login.is_some() || config.password.is_some() || config.password_hash.is_some() {
            ensure!(
                config
                    .login
                    .as_deref()
                    .is_some_and(|name| !name.is_empty() && !name.contains(':'))
                    && (config
                        .password
                        .as_deref()
                        .is_some_and(|password| !password.is_empty())
                        || config
                            .password_hash
                            .as_deref()
                            .is_some_and(|digest| !digest.is_empty())),
                "Basic management authentication requires a login and password or hash"
            );
            config.password_hash = config.password_hash.filter(|digest| !digest.is_empty());
            if let Some(digest) = &config.password_hash {
                ensure!(
                    digest.len() == 64 && digest.bytes().all(|byte| byte.is_ascii_hexdigit()),
                    "Invalid Basic management password hash"
                );
            }
        }
        Ok(Self {
            config,
            container: container_unauthenticated_management(),
            cookie: format!("RUSTLE_GUID_{}", hex::encode(random::<8>())),
            sessions: Mutex::new(BTreeMap::new()),
            diagnostic_cursors: Mutex::new(BTreeMap::new()),
        })
    }

    pub(super) fn configured(&self) -> bool {
        self.has_basic() || self.key().is_some()
    }

    pub(super) fn key(&self) -> Option<&str> {
        self.config.api_key.as_deref().filter(|key| !key.is_empty())
    }

    pub(super) fn has_basic(&self) -> bool {
        self.config.login.is_some()
    }

    fn basic(&self, request: &Request) -> bool {
        if !self.has_basic() {
            return self.key().is_none()
                && header(request, "Host").is_some_and(loopback_host)
                && (self.container
                    || request
                        .remote_addr()
                        .is_some_and(|address| address.ip().is_loopback()));
        }
        let Some(encoded) =
            header(request, "Authorization").and_then(|value| value.strip_prefix("Basic "))
        else {
            return false;
        };
        let Ok(fields) = BASE64.decode(encoded.as_bytes()) else {
            return false;
        };
        let Some(offset) = fields.iter().position(|&byte| byte == b':') else {
            return false;
        };
        let (user, password) = (&fields[..offset], &fields[offset + 1..]);
        let expected = self.config.login.as_deref().unwrap_or_default().as_bytes();
        if !bool::from(user.ct_eq(expected)) {
            return false;
        }
        if let Some(hash) = &self.config.password_hash {
            let mut digest = Sha256::new();
            digest.update(self.config.password_salt.as_deref().unwrap_or_default());
            digest.update(password);
            return bool::from(
                hex::encode(digest.finalize())
                    .as_bytes()
                    .ct_eq(hash.to_ascii_lowercase().as_bytes()),
            );
        }
        bool::from(
            password.ct_eq(
                self.config
                    .password
                    .as_deref()
                    .unwrap_or_default()
                    .as_bytes(),
            ),
        )
    }

    fn primary_authorized(&self, request: &Request) -> bool {
        self.basic(request)
            || self.matches_configured_key(header(request, "X-Api-Key").or_else(|| bearer(request)))
    }

    fn matches_configured_key(&self, supplied: Option<&str>) -> bool {
        self.key()
            .zip(supplied)
            .is_some_and(|(key, supplied)| bool::from(supplied.as_bytes().ct_eq(key.as_bytes())))
    }

    pub(super) fn authorized(&self, request: &Request) -> bool {
        self.primary_authorized(request)
            || bearer(request).is_some_and(|token| self.valid_session(None, token))
    }

    fn valid_session(&self, cookie: Option<&str>, token: &str) -> bool {
        let sessions = self.sessions.lock().unwrap();
        let now = Instant::now();
        let matches = |(valid, expires, _): &(String, Instant, bool)| {
            now < *expires && bool::from(valid.as_bytes().ct_eq(token.as_bytes()))
        };
        match cookie {
            Some(cookie) => sessions
                .get(cookie)
                .is_some_and(|session| session.2 && matches(session)),
            None => sessions
                .values()
                .any(|session| !session.2 && matches(session)),
        }
    }

    pub(super) fn special(&self, request: Request, node: &Node) -> Option<Request> {
        let url = request.url().to_owned();
        let path = url.split_once('?').map_or(url.as_str(), |(path, _)| path);
        if !same_origin(
            header_values(&request, "Origin"),
            header(&request, "Host"),
            self.config.force_https,
        ) {
            reply(request, 403, json!("cross-origin management request"));
            return None;
        }
        let mut request = request;
        let gui_fields = if path == "/gui/" {
            match legacy_fields(&mut request) {
                Ok(fields) => Some(fields),
                Err(error) => {
                    reply(request, 400, json!(error.to_string()));
                    return None;
                }
            }
        } else {
            None
        };
        let asset = match path {
            "/" | "/gui" => {
                if request.method() == &Method::Get {
                    respond(
                        request,
                        302,
                        "text/plain; charset=utf-8",
                        b"".to_vec(),
                        &[("Location", "/gui/")],
                    );
                } else {
                    reply(request, 405, json!("unsupported method"));
                }
                return None;
            }
            "/gui/"
                if !gui_fields
                    .as_ref()
                    .is_some_and(|fields| fields.contains_key("action")) =>
            {
                Some((
                    "text/html; charset=utf-8",
                    &include_bytes!("../../assets/index.html")[..],
                ))
            }
            "/gui/app.css" => Some((
                "text/css; charset=utf-8",
                &include_bytes!("../../assets/app.css")[..],
            )),
            "/gui/app.js" => Some((
                "application/javascript; charset=utf-8",
                &include_bytes!("../../assets/app.js")[..],
            )),
            _ => None,
        };
        if let Some((format, asset)) = asset {
            if request.method() != &Method::Get {
                reply(request, 405, json!("unsupported method"));
            } else if self.has_basic() && !self.basic(&request) {
                unauthorized(request, true);
            } else {
                respond(
                    request,
                    200,
                    format,
                    asset.to_vec(),
                    &[
                        ("Content-Security-Policy", POLICY),
                        ("X-Content-Type-Options", "nosniff"),
                        ("X-Frame-Options", "DENY"),
                    ],
                );
            }
            return None;
        }
        if matches!(request.method(), Method::Get | Method::Post)
            && matches!(path, "/gui/token.html" | "/api/v2/token")
        {
            let legacy = path == "/gui/token.html";
            // A short-lived session token is not a primary credential and
            // cannot be exchanged for a new session.
            let authorized = if legacy {
                self.basic(&request)
            } else {
                self.primary_authorized(&request)
            };
            if authorized {
                self.issue(request, legacy);
            } else {
                unauthorized(request, legacy || self.has_basic());
            }
            return None;
        }
        if path == "/gui/" {
            self.legacy(request, node, gui_fields.unwrap_or_default());
            return None;
        }
        Some(request)
    }

    fn issue_session(&self, legacy: bool) -> (String, String) {
        let now = Instant::now();
        let cookie = hex::encode(random::<24>());
        let token = hex::encode(random::<24>());
        {
            let mut sessions = self.sessions.lock().unwrap();
            sessions.retain(|_, item| item.1 > now);
            if sessions.len() >= 256 {
                sessions.pop_first();
            }
            sessions.insert(
                cookie.clone(),
                (token.clone(), now + Duration::from_secs(1800), legacy),
            );
        }
        (cookie, token)
    }

    fn issue(&self, request: Request, legacy: bool) {
        let (cookie, token) = self.issue_session(legacy);
        let cookie = format!(
            "{}={cookie}; Path=/; HttpOnly; SameSite=Strict{}",
            self.cookie,
            if self.config.force_https {
                "; Secure"
            } else {
                ""
            },
        );
        let (body, format) = if legacy {
            (
                format!("<!doctype html><div id='token' hidden>{token}</div>"),
                "text/html; charset=utf-8",
            )
        } else {
            (
                json!({"status": 200, "data": {"token": token}}).to_string(),
                "application/json",
            )
        };
        let cookie_header = [("Set-Cookie", cookie.as_str())];
        let headers: &[(&str, &str)] = if legacy { &cookie_header } else { &[] };
        respond(request, 200, format, body.into_bytes(), headers);
    }

    fn legacy_events(
        &self,
        node: &Node,
        token: &str,
        fields: &BTreeMap<String, String>,
    ) -> Result<Value> {
        let mut query = fields.clone();
        query.entry("timeout".into()).or_insert_with(|| "25".into());
        if !query.contains_key("after") {
            let previous = self.diagnostic_cursors.lock().unwrap().get(token).copied();
            let cursor = if let Some(previous) = previous {
                previous
            } else {
                node.diagnostics.route(
                    node,
                    &Method::Get,
                    &["events"],
                    &json!({}),
                    &BTreeMap::new(),
                )?["next"]
                    .as_u64()
                    .unwrap_or(0)
            };
            query.insert("after".into(), cursor.to_string());
        }
        let response =
            node.diagnostics
                .route(node, &Method::Get, &["events"], &json!({}), &query)?;
        let mut cursors = self.diagnostic_cursors.lock().unwrap();
        if cursors.len() >= 256 && !cursors.contains_key(token) {
            cursors.pop_first();
        }
        cursors.insert(token.to_owned(), response["next"].as_u64().unwrap_or(0));
        let events: Vec<_> = response["events"]
            .as_array()
            .into_iter()
            .flatten()
            .map(|event| json!({"id": event["id"], "value": event}))
            .collect();
        Ok(json!({"status": 200, "value": events}))
    }

    fn legacy(&self, request: Request, node: &Node, values: BTreeMap<String, String>) {
        if !self.basic(&request) {
            unauthorized(request, true);
            return;
        }
        let result = (|| {
            let cookie = header(&request, "Cookie")
                .and_then(|header| {
                    header.split(';').find_map(|piece| {
                        let (name, value) = piece.trim().split_once('=')?;
                        (name == self.cookie).then_some(value)
                    })
                })
                .context("missing management session")?;
            let token = values.get("token").context("missing management token")?;
            ensure!(
                self.valid_session(Some(cookie), token),
                "invalid management session"
            );
            if values
                .get("action")
                .is_some_and(|action| action == "events")
            {
                return self.legacy_events(node, token, &values);
            }
            legacy_action(node, &self.config, request.method(), &values)
        })();
        match result {
            Ok(data) => respond(
                request,
                200,
                "application/json",
                data.to_string().into_bytes(),
                &[],
            ),
            Err(error) if error.is::<rusqlite::Error>() => {
                reply(request, 500, json!("Storage operation failed"))
            }
            Err(error) => {
                let status = error
                    .downcast_ref::<RequestError>()
                    .map_or(400, |error| error.0);
                reply(request, status, json!(error.to_string()));
            }
        }
    }
}

pub(super) fn unauthorized(request: Request, basic: bool) {
    // API-key-only REST clients use Bearer, not Basic. A Basic challenge
    // would block dashboard fetch on Chromium's native login prompt.
    let challenge = if basic {
        "Basic realm=\"Rustle Sync\""
    } else {
        "Bearer realm=\"Rustle Sync\""
    };
    let body = json!({"status": 401, "error": "Authentication required"}).to_string();
    respond(
        request,
        401,
        "application/json",
        body.into_bytes(),
        &[("WWW-Authenticate", challenge)],
    );
}

fn header_values<'a>(request: &'a Request, field: &'static str) -> impl Iterator<Item = &'a str> {
    request
        .headers()
        .iter()
        .filter(move |header| header.field.equiv(field))
        .map(|header| header.value.as_str())
}

fn header<'a>(request: &'a Request, field: &'static str) -> Option<&'a str> {
    let mut headers = header_values(request, field);
    let value = headers.next()?;
    headers.next().is_none().then_some(value)
}

fn bearer(request: &Request) -> Option<&str> {
    let (scheme, token) = header(request, "Authorization")?.split_once(' ')?;
    scheme.eq_ignore_ascii_case("bearer").then_some(token)
}

fn same_origin<'a>(
    mut origins: impl Iterator<Item = &'a str>,
    host: Option<&str>,
    secure: bool,
) -> bool {
    let Some(origin) = origins.next() else {
        return true;
    };
    let scheme = if secure { "https" } else { "http" };
    origins.next().is_none()
        && host.is_some_and(|host| !host.is_empty() && origin == format!("{scheme}://{host}"))
}

fn respond(request: Request, status: u16, mime: &str, body: Vec<u8>, headers: &[(&str, &str)]) {
    let mut response = Response::from_data(body).with_status_code(status);
    for (name, value) in [
        ("Content-Type", mime),
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
    ]
    .into_iter()
    .chain(headers.iter().copied())
    {
        if let Ok(header) = Header::from_bytes(name, value) {
            response.add_header(header);
        }
    }
    let _ = request.respond(response);
}

fn legacy_fields(request: &mut Request) -> Result<BTreeMap<String, String>> {
    let query = request.url().split_once('?').map_or("", |(_, query)| query);
    let mut values = parameters(query)?;
    if request.method() == &Method::Post && request.body_length() != Some(0) {
        let mut body = String::new();
        request.as_reader().take(65537).read_to_string(&mut body)?;
        if !body.is_empty() {
            ensure!(
                body.len() <= 65536
                    && header(request, "Content-Type").is_some_and(|kind| {
                        kind.split(';').next().is_some_and(|name| {
                            name.trim()
                                .eq_ignore_ascii_case("application/x-www-form-urlencoded")
                        })
                    }),
                "invalid legacy management form"
            );
            values.extend(parameters(&body)?);
        }
    }
    Ok(values)
}

pub(super) fn parameters(query: &str) -> Result<BTreeMap<String, String>> {
    let mut values = BTreeMap::new();
    for pair in query.split('&').filter(|field| !field.is_empty()).take(129) {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        values.insert(
            String::from_utf8(decode_query(name)?)?,
            String::from_utf8(decode_query(value)?)?,
        );
    }
    ensure!(values.len() <= 128, "too many management parameters");
    Ok(values)
}

fn legacy_action(
    node: &Node,
    web: &WebUi,
    method: &Method,
    fields: &BTreeMap<String, String>,
) -> Result<Value> {
    let route = |method, path: &[&str], body| route_request(node, method, path, body, "");
    let flag = |name: &str| {
        fields
            .get(name)
            .is_some_and(|value| matches!(&*value.to_ascii_lowercase(), "1" | "true" | "yes"))
    };
    let action = fields.get("action").context("missing action")?.as_str();
    let id = fields
        .get("folderid")
        .or_else(|| fields.get("id"))
        .map_or("", String::as_str);
    let write = method == &Method::Post;
    let value = match action {
        "history" => {
            let mut query = fields.clone();
            query.insert("limit".into(), fields.get("length").cloned().unwrap_or_else(|| "100".into()));
            if let Some(start) = fields.get("startid") {
                query.insert("after".into(), start.parse::<u64>()?.saturating_sub(1).to_string());
            }
            let mut result = node.diagnostics.route(node, &Method::Get, &["client", "history"], &json!({}), &query)?["history"].clone();
            if let Some(rows) = result.as_array_mut() {
                for row in rows {
                    let kind = match (row["kind"].as_str(), row["level"].as_str()) {
                        (Some("file"), _) => 3,
                        (_, Some("warning")) => 1,
                        (_, Some("error")) => 2,
                        _ => 0,
                    };
                    row["type"] = json!(kind);
                }
            }
            result
        }
        "getnotifications" => node.diagnostics.route(node, &Method::Get, &["notifications"], &json!({}), fields)?["notifications"].clone(),
        "deletenotification" => node.diagnostics.route(node, &Method::Delete, &["notifications", id], &json!({}), fields)?,
        "getlog" => {
            let response = node.diagnostics.route(node, &Method::Get, &["debug", "log"], &json!({}), fields)?;
            let lines: Vec<_> = response["lines"].as_array().into_iter().flatten()
                .map(|event| &event["message"]).collect();
            return Ok(json!({"status": 200, "lines": lines}));
        }
        "getsessionstats" | "resetsessionstats" => {
            ensure!(matches!(method, Method::Get | Method::Post), "unsupported method");
            let reset = action == "resetsessionstats";
            let result = node.diagnostics.traffic_statistics(node, reset);
            if reset {
                node.diagnostics.record("management", "Transfer counters reset", None);
            }
            result
        }
        "getchartdata" => {
            ensure!(matches!(method, Method::Get | Method::Post), "unsupported method");
            node.diagnostics.chart(fields)?
        }
        "getdisksinfo" => {
            ensure!(matches!(method, Method::Get | Method::Post), "unsupported method");
            json!(node.diagnostics.disks(node))
        }
        "getperformancewarnings" => {
            ensure!(matches!(method, Method::Get | Method::Post), "unsupported method");
            let disks = node.diagnostics.disks(node);
            json!(disks.iter().filter(|disk| disk["free"] == 0).map(|disk| json!({
                "id": disk["id"], "path": disk["path"], "message": "No available disk space"
            })).collect::<Vec<_>>())
        }
        "getpeersstat" => {
            ensure!(matches!(method, Method::Get | Method::Post), "unsupported method");
            let folders = route(&Method::Get, &["folders"], json!({}))?;
            let mut rows = Vec::new();
            for folder in ["folders", "disconnectedfolders"].iter()
                .flat_map(|key| folders[key].as_array().into_iter().flatten()) {
                let fid = folder["id"].as_str().context("missing folder id")?;
                let statuses = route(&Method::Get, &["folders", fid, "peers"], json!({}))?;
                for peer in statuses["peers"].as_array().into_iter().flatten() {
                    if peer["discovered"] == true { continue; }
                    rows.push(json!({"transfer_id": fid, "id": peer["id"], "name": peer["name"],
                        "online": peer["online"], "lastseen": peer["lastseen"],
                        "transport": peer["transport"], "address": peer["address"]}));
                }
            }
            rows.sort_by(|a, b| (a["transfer_id"].as_str(), a["id"].as_str())
                .cmp(&(b["transfer_id"].as_str(), b["id"].as_str())));
            json!(rows)
        }
        "getwarnings" | "getlockedfiles" => {
            ensure!(matches!(method, Method::Get | Method::Post), "unsupported method");
            let diagnostic_flag = |name: &str, default: bool| -> Result<bool> {
                match fields.get(name).map(String::as_str) {
                    None => Ok(default),
                    Some("1" | "true") => Ok(true),
                    Some("0" | "false") => Ok(false),
                    _ => anyhow::bail!("Expected a boolean"),
                }
            };
            ensure!(!id.is_empty() && diagnostic_flag("isfolder", true)?, "A folder id is required");
            route(&Method::Get, &["folders", id], json!({})).map_err(|error| {
                if error.is::<NotFound>() { RequestError(404, "Unknown folder").into() } else { error }
            })?;
            if action == "getwarnings" {
                diagnostic_flag("all", false)?;
                diagnostic_flag("full", false)?;
                let alerts = route(&Method::Get, &["alerts"], json!({}))?;
                json!(alerts["alerts"].as_array().into_iter().flatten()
                    .filter(|warning| warning["folder"] == id).collect::<Vec<_>>())
            } else {
                let limit = fields.get("limit").map_or(Ok(100), |v| v.parse::<usize>())?;
                ensure!((1..=1000).contains(&limit), "limit must be between 1 and 1000");
                let mounted = {
                    let registered = node.registered.lock().unwrap();
                    let network = registered.persisted.folders.iter()
                        .find(|(network, entry)| entry.local_id.as_deref().unwrap_or(network) == id)
                        .map(|(network, _)| network.as_str());
                    network.and_then(|network| registered.folders.get(network).cloned())
                }.or_else(|| node.advanced.lock().unwrap().mounted_folder(id));
                let rows = mounted.map_or_else(Vec::new, |folder| folder.locked_files(limit));
                json!(rows.into_iter().map(|(path, error)| json!({"path": super::management_file_name(&path.join(&b'/')), "error": error, "type": "busy"})).collect::<Vec<_>>())
            }
        }
        "version" => json!(env!("CARGO_PKG_VERSION")),
        "getwebuicontext" => {
            return Ok(json!({"status": 200, "context": web.context.as_deref().unwrap_or("{}")}));
        }
        "getappinfo" => json!({
            "branding": "Rustle Sync",
            "install": "standalone",
            "placeholders_enabled": true,
        }),
        "getsysteminfo" => {
            use nix::unistd::{geteuid, gethostname, User};
            let hostname = gethostname().ok().and_then(|name| name.into_string().ok()).unwrap_or_default();
            let username = User::from_uid(geteuid()).ok().flatten().map(|user| user.name).unwrap_or_default();
            json!({"os": std::env::consts::OS, "hostname": hostname,
                   "language": "zh-CN", "username": username})
        }
        "licenseagreed" => {
            json!({"usertermsagreed": true, "licenseagreed": true, "iswebuicredentialsset": true})
        }
        "getsyncfolders" => {
            ensure!(!write, "unsupported method");
            let mut result = route(&Method::Get, &["folders"], json!({}))?;
            if let Some(active) = result["folders"].as_array_mut() {
                let disconnected =
                    route(&Method::Get, &["folders"], json!({}))?["disconnectedfolders"].clone();
                active.extend(disconnected.as_array().into_iter().flatten().cloned());
            }
            return Ok(json!({"status": 200, "folders": result["folders"]}));
        }
        "getdisconnectedfolders" => {
            route(&Method::Get, &["folders"], json!({}))?["disconnectedfolders"].clone()
        }
        "folderpref" => route(&Method::Get, &["folders", id, "prefs"], json!({}))?,
        "setfolderpref" => {
            let lookup;
            let id = if id.is_empty() {
                let secret = fields.get("secret").ok_or(NotFound)?;
                let name = fields.get("name").ok_or(NotFound)?;
                let share = hex::encode(ShareKey::parse(secret)?.share);
                let registered = node.registered.lock().unwrap();
                let entry = registered.persisted.folders.get(&share).ok_or(NotFound)?;
                ensure!(entry.user_share() && !entry.disconnected && entry.name == *name, NotFound);
                lookup = share;
                &lookup
            } else {
                id
            };
            let mut input = preferences(fields);
            if let Some(priority) = fields.get("transferpriority") {
                input["transferpriority"] = json!(priority.parse::<u8>()?);
            }
            route(&Method::Patch, &["folders", id, "prefs"], input)?
        }
        "settings" => route(&Method::Get, &["client", "settings"], json!({}))?,
        "setsettings" => {
            let mut update = serde_json::Map::new();
            for name in ["devicename", "folders_storage_path", "files_default_path"] {
                if let Some(value) = fields.get(name) { update.insert(name.into(), json!(value)); }
            }
            for name in ["dlrate", "ulrate", "sync_trash_ttl", "share_file_ttl", "defaultsynclevel"] {
                if let Some(value) = fields.get(name) { update.insert(name.into(), json!(value.parse::<i64>()?)); }
            }
            route(&Method::Patch, &["client", "settings"], Value::Object(update))?
        }
        "getfoldersstoragepath" | "setfoldersstoragepath" | "getfoldersettings" => {
            let settings = if action == "setfoldersstoragepath" {
                route(&Method::Patch, &["client", "settings"], json!({"folders_storage_path": fields.get("path")}))?
            } else { route(&Method::Get, &["client", "settings"], json!({}))? };
            if action == "getfoldersettings" {
                return Ok(json!({"status": 200, "folders": {"default": settings["folders_storage_path"]}}));
            }
            json!({"path": settings["folders_storage_path"]})
        }
        "getsuggestedpath" => {
            let data = route(&Method::Post, &["client", "suggestedfolderpath"], json!({"foldername": fields.get("foldername")}))?;
            return Ok(json!({"status": 200, "path": data["path"]}));
        }
        "getdir" | "adddir" | "getattr" => return directory_action(node, action, fields),
        "getscheduler" | "setscheduler" => {
            let schedule = if action == "setscheduler" {
                let rules: Value = serde_json::from_str(fields.get("rules").context("missing schedule rules")?)?;
                route(&Method::Patch, &["client", "schedule"], json!({"enabled": flag("enabled"), "rules": rules}))?
            } else {
                route(&Method::Get, &["client", "schedule"], json!({}))?
            };
            return Ok(json!({"status": 200, "enabled": schedule["enabled"], "value": {"rules": schedule["rules"]}}));
        }
        "getpause" => route(&Method::Get, &["client"], json!({}))?["paused"].clone(),
        "pause" | "setpause" | "getstatuses" => {
            if action == "setpause" {
                route(&Method::Patch, &["client"], json!({"paused": flag("value")}))?;
            }
            let mut result = node.pause_status();
            if action == "getstatuses" {
                result["loading"] = json!(false);
                result["speed"] = json!({
                    "downspeed": node.rates.download.speed(),
                    "upspeed": node.rates.upload.speed(),
                });
            }
            result
        }
        "getpendingrequests" => node.legacy_pending_requests()?,
        "setrequeststatus" | "setuserpermission" => {
            let pending = action == "setrequeststatus";
            let level = fields.get(if pending { "status" } else { "access" })
                .context("missing advanced access level")?.as_str();
            let (change, role) = match (pending, level) {
                (true, "1") => ("deny", None),
                (false, "1") => ("revoke", None),
                (true, "2") => ("approve", Some("read")),
                (true, "3") => ("approve", Some("write")),
                (false, "2") => ("role", Some("read")),
                (false, "3") => ("role", Some("write")),
                _ => anyhow::bail!("unsupported advanced access level"),
            };
            let folder = fields.get("folderid").context("missing advanced folder ID")?;
            let member = fields.get(if pending { "fingerprint" } else { "userid" })
                .context("missing advanced member ID")?;
            route(&Method::Post, &["advanced", folder, "members"],
                json!({"member": member, "action": change, "role": role}))?
        }
        "getmasterfolder" => {
            let status = route(&Method::Get, &["master"], json!({}))?;
            if status.get("active").and_then(Value::as_bool) == Some(false) {
                json!({"secret": ""})
            } else {
                status
            }
        }
        "setmfsecret" => {
            let mut input = preferences(fields);
            for key in ["secret", "username", "name", "known_hosts"] {
                if let Some(value) = fields.get(key) { input[key] = json!(value); }
            }
            if let Some(level) = fields.get("defaultsynclevel") { input["defaultsynclevel"] = json!(level.parse::<u8>()?); }
            route(&Method::Post, &["master"], input)?
        }
        "renamedevice" => route(&Method::Patch, &["master", "devices", fields.get("peerid").context("missing device ID")?], json!({"name": fields.get("name")}))?,
        "getmfdevices" => route(&Method::Get, &["master", "devices"], json!({}))?["devices"].clone(),
        "disconnectmf" => route(&Method::Delete, &["master"], json!({}))?,
        "defaultsynclevel" => route(&Method::Get, &["client", "settings"], json!({}))?["defaultsynclevel"].clone(),
        "setdefaultsynclevel" => route(&Method::Patch, &["client", "settings"], json!({
            "defaultsynclevel": fields.get("synclevel").context("missing sync level")?.parse::<u8>()?,
        }))?["defaultsynclevel"].clone(),
        "useridentity" | "setuseridentity" => {
            if action == "setuseridentity" {
                let active = route(&Method::Get, &["master"], json!({}))?["active"] == true;
                route(if active { &Method::Patch } else { &Method::Post }, &["master"], json!({"name": fields.get("username")}))?;
            }
            let status = route(&Method::Get, &["master"], json!({}))?;
            json!({"username": status["identity_name"].as_str().unwrap_or_default(), "active": status["active"]})
        }
        "addsyncfolder" => {
            let mut body = preferences(fields);
            if let Some(priority) = fields.get("transferpriority") {
                body["transferpriority"] = json!(priority.parse::<u8>()?);
            }
            for name in ["path", "secret", "link", "name", "known_hosts", "force"] {
                if let Some(value) = fields.get(name) {
                    body[name] = json!(value);
                }
            }
            match route(&Method::Post, &["folders"], body) {
                Ok(value) => value,
                Err(error) => match error.downcast_ref::<super::NonemptyDirectory>() {
                    Some(nonempty) => json!({"error": nonempty.0, "message": nonempty.to_string()}),
                    None => return Err(error),
                },
            }
        }
        "filejobpath" => {
            let data = route(&Method::Get, &["jobs"], json!({}))?;
            json!({"path": data["path"], "show_always": data["show_always"]})
        }
        "setfilejobpath" => {
            let mut input = json!({"files_default_path": fields.get("path")});
            if fields.contains_key("show_always") {
                input["files_default_show_always"] = json!(flag("show_always"));
            }
            let data = route(
                &Method::Patch,
                &["client", "settings"],
                input,
            )?;
            json!({"path": data["files_default_path"], "show_always": data["files_default_show_always"]})
        }
        "addmasterjob" => {
            let mut body = preferences(fields);
            body["commit"] = json!(false);
            route(&Method::Post, &["jobs", "send"], body)?
        }
        "addpathtojob" => route(
            &Method::Post,
            &["jobs", id, "paths"],
            json!({"path": fields.get("path")}),
        )?,
        "commitmasterjob" => route(
            &Method::Post,
            &["jobs", id, "commit"],
            json!({"hosts": fields.get("hosts")}),
        )?,
        "setjobttl" => route(
            &Method::Patch,
            &["jobs", id, "ttl"],
            json!({"ttl": fields.get("ttl").context("missing job TTL")?.parse::<u64>()?}),
        )?,
        "createjoblink" => route(
            &Method::Post,
            &["jobs", id, "link"],
            json!({"name": fields.get("name")}),
        )?,
        "parselink" => route(
            &Method::Post,
            &["jobs", "parse"],
            json!({"link": fields.get("link")}),
        )?,
        "addslavejob" => {
            let mut body = preferences(fields);
            for name in ["link", "path", "known_hosts", "hosts"] {
                if let Some(value) = fields.get(name).filter(|value| !value.is_empty()) { body[name] = json!(value); }
            }
            route(&Method::Post, &["jobs", "receive"], body)?
        }
        "getsharedfiles" => route(&Method::Get, &["jobs", id, "files"], json!({}))?,
        "getjobpref" | "jobpref" => route(&Method::Get, &["jobs", id, "prefs"], json!({}))?,
        "setjobpref" => {
            let fields = ["usehosts", "searchlan", "searchdht", "usetracker", "relay"]
                .into_iter()
                .filter(|name| fields.contains_key(*name))
                .map(|name| (name.to_owned(), json!(flag(name))))
                .collect();
            route(
                &Method::Patch,
                &["jobs", id, "prefs"],
                Value::Object(fields),
            )?
        }
        "getsyncjobs" => route(&Method::Get, &["jobs"], json!({}))?,
        "removejob" => route(&Method::Delete, &["jobs", id], json!({}))?,
        "knownhosts" => {
            let kind = if fields.get("isfolder").is_none_or(|_| flag("isfolder")) { "folders" } else { "jobs" };
            let hosts = route(&Method::Get, &[kind, id, "knownhosts"], json!({}))?;
            legacy_hosts(&hosts)
        }
        "setknownhosts" if fields.get("isfolder").is_some_and(|_| !flag("isfolder")) => {
            let hosts = fields.get("hosts").context("missing known hosts")?;
            route(
                &Method::Patch,
                &["jobs", id, "knownhosts"],
                json!({"hosts": hosts}),
            )?;
            let peers: Vec<_> = hosts
                .split(',')
                .map(str::trim)
                .filter(|host| !host.is_empty())
                .map(|peer| json!({"peer": peer}))
                .collect();
            json!(peers)
        }
        "setknownhosts" => {
            let hosts = fields.get("hosts").context("missing known hosts")?;
            legacy_hosts(&route(&Method::Patch, &["folders", id, "knownhosts"], json!({"hosts": hosts}))?)
        }
        "rescanfolder" | "removefolder" | "updatepath" | "adddisconnectedfolder" => {
            match action {
                "rescanfolder" => route(&Method::Post, &["folders", id, "rescan"], json!({}))?,
                "removefolder" => {
                    route(&Method::Delete, &["folders", id], json!({"fromalldevices": flag("fromalldevices")}))?
                }
                "updatepath" => route(&Method::Patch, &["folders", id], json!({"path": fields.get("newpath").context("missing folder path")?}))?,
                _ => route(&Method::Patch, &["folders", id], json!({"path": fields.get("path").context("missing folder path")?, "selective": flag("selectivesync")}))?,
            };
            json!({"folderid": id})
        }
        "getpeers" => route(&Method::Get, &["folders", id, "peers"], json!({}))?["peers"].clone(),
        "getarchivefilepath" => {
            let hash = fields.get("hash").context("missing archive hash")?;
            ensure!(matches!(BASE64.decode(hash.as_bytes())?.len(), 20 | 32), "invalid archive hash");
            let versions = route(&Method::Get, &["folders", id, "archive"], json!({}))?;
            json!(versions["versions"].as_array().into_iter().flatten().find(|item| item["hash"] == *hash)
                .and_then(|item| item["archive_path"].as_str()).unwrap_or_default())
        }
        "getfileslist" | "setfilemode" => {
            let result = route(&Method::Get, &["folders", id, "files"], json!({}))?;
            let files = result["files"].as_array().context("missing file list")?;
            let path = fields.get("path").map_or("", |path| path.trim_matches('/'));
            if action == "setfilemode" {
                let file = files.iter().find(|file| file["path"] == path).context("unknown file")?;
                let file = file["id"].as_str().context("missing file ID")?;
                route(&Method::Patch, &["folders", id, "files", file], json!({"download": flag("selected"), "remove": flag("removefromall")}))?;
                json!({"folderid": id})
            } else {
                let files = files.iter().filter(|file| file["path"].as_str().is_some_and(|name| name.rsplit_once('/').map_or("", |(parent, _)| parent) == path)).collect::<Vec<_>>();
                json!({"files": files, "totalsize": files.len(), "requestid": fields.get("requestid").map_or("", String::as_str)})
            }
        }
        "setselectivesync" => {
            route(&Method::Patch, &["folders", id], json!({"synclevel": if flag("selectivesync") { 1 } else { 2 }, "clear": flag("clearfoldercontents")}))?;
            json!({"folderid": id})
        }
        "secret" => {
            let version = match fields.get("type").map(String::as_str) {
                None | Some("1") => 3,
                Some("0") => 2,
                Some("4") => 4,
                _ => anyhow::bail!("invalid secret type"),
            };
            route(&Method::Post, &["secret"], json!({"version": version}))?
        }
        _ => anyhow::bail!("unsupported legacy management action"),
    };
    Ok(json!({"status": 200, "value": value}))
}

fn preferences(input: &BTreeMap<String, String>) -> Value {
    let mut flags = serde_json::Map::new();
    for (field, aliases) in [
        ("searchlan", ["searchlan", "search_lan"]),
        ("searchdht", ["searchdht", "use_dht"]),
        ("usetracker", ["usetracker", "use_tracker"]),
        ("relay", ["relay", "use_relay_server"]),
        ("usehosts", ["usehosts", "use_known_hosts"]),
        ("deletetotrash", ["deletetotrash", "use_sync_trash"]),
        ("override", ["override", "overwrite_changes"]),
        ("paused", ["paused", "paused"]),
        ("placeholders", ["placeholders", "enable_placeholders"]),
    ] {
        if let Some(value) = aliases.into_iter().find_map(|name| input.get(name)) {
            flags.insert(field.into(), json!(truth(value)));
        }
    }
    Value::Object(flags)
}

fn truth(value: &str) -> bool {
    matches!(value.to_ascii_lowercase().as_str(), "1" | "true" | "yes")
}

fn legacy_hosts(value: &Value) -> Value {
    let hosts = value["knownhosts"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|host| {
            let name = host["host"].as_str()?;
            let port = host["port"].as_u64()?.try_into().ok()?;
            let entry = super::KnownHost {
                host: name.into(),
                port,
            };
            Some(json!({"peer": entry.format()}))
        })
        .collect::<Vec<_>>();
    json!(hosts)
}

pub(super) fn display_server_path(path: &Path) -> Result<String> {
    #[cfg(windows)]
    {
        crate::folder::windows_paths::windows_display_path(
            path.to_str().context("Non-Unicode Windows server path")?,
        )
        .map_err(anyhow::Error::msg)
    }
    #[cfg(not(windows))]
    {
        Ok(path.to_str().context("Non-Unicode server path")?.to_owned())
    }
}

fn directory_action(node: &Node, action: &str, fields: &BTreeMap<String, String>) -> Result<Value> {
    use rustix::fs::{access, statvfs, Access};

    let raw = fields.get("dir").or_else(|| fields.get("path"));
    #[cfg(windows)]
    let normalized = raw
        .map(|path| crate::folder::windows_paths::windows_server_path(path))
        .transpose()
        .map_err(anyhow::Error::msg)?;
    #[cfg(windows)]
    let raw = normalized.as_ref();
    let raw = raw.map(|path| Path::new(path)).unwrap_or(&node.directory);
    ensure!(raw.is_absolute(), "an absolute server path is required");
    let path = match raw.canonicalize() {
        Ok(path) => path,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && action != "getdir" => {
            let name = raw.file_name().context("missing directory name")?;
            raw.parent()
                .context("missing parent directory")?
                .canonicalize()?
                .join(name)
        }
        Err(error) => return Err(error.into()),
    };
    ensure!(
        path.starts_with(&node.directory),
        "directory is outside the configured root"
    );
    match action {
        "adddir" => {
            let displayed = display_server_path(&path)?;
            fs::create_dir(&path)?;
            Ok(json!({"status": 200, "path": displayed}))
        }
        "getattr" => Ok(
            json!({"status": 200, "read": access(&path, Access::READ_OK).is_ok(), "write": access(&path, Access::WRITE_OK).is_ok(),
            "exec": access(&path, Access::EXEC_OK).is_ok(), "dir": path.is_dir(), "available_space": statvfs(&path).map_or(0, |info| info.f_bavail.saturating_mul(info.f_frsize))}),
        ),
        _ => {
            let mut entries: Vec<PathBuf> = fs::read_dir(&path)?
                .map(|entry| entry.map(|entry| entry.path()))
                .collect::<std::io::Result<_>>()?;
            entries.sort_unstable();
            let files_requested = fields.get("files").is_some_and(|value| truth(value));
            let mut folders = Vec::new();
            let mut files = Vec::new();
            for path in entries {
                #[cfg(windows)]
                let displayed = display_server_path(&path)?;
                #[cfg(not(windows))]
                let displayed = path.to_string_lossy();
                let value = json!({"name": path.file_name().unwrap_or_default().to_string_lossy(), "path": displayed});
                if path.is_dir() {
                    folders.push(value);
                } else if files_requested && path.is_file() {
                    files.push(value);
                }
            }
            Ok(json!({"status": 200, "folders": folders, "files": files}))
        }
    }
}

#[cfg(test)]
mod session_policy_tests {
    use super::*;

    #[test]
    fn origin_requires_one_value_and_matching_transport() {
        let host = Some("localhost:8888");
        let https = "https://localhost:8888";
        let http = "http://localhost:8888";
        assert!(same_origin([https].into_iter(), host, true));
        assert!(same_origin([http].into_iter(), host, false));
        assert!(!same_origin([http].into_iter(), host, true));
        assert!(!same_origin([https, https].into_iter(), host, true));
        assert!(!same_origin([https].into_iter(), None, true));
        assert!(same_origin([].into_iter(), host, true));
    }

    #[test]
    fn legacy_session_is_cookie_bound_and_api_session_not_a_primary_key() {
        let auth = Management {
            config: WebUi {
                api_key: Some("fixture-key".to_owned()),
                ..WebUi::default()
            },
            container: false,
            cookie: "fixture-cookie".to_owned(),
            sessions: Mutex::new(BTreeMap::new()),
            diagnostic_cursors: Mutex::new(BTreeMap::new()),
        };
        let (legacy_cookie, legacy_token) = auth.issue_session(true);
        let (api_cookie, api_token) = auth.issue_session(false);
        assert!(auth.valid_session(Some(&legacy_cookie), &legacy_token));
        assert!(!auth.valid_session(None, &legacy_token));
        assert!(!auth.valid_session(Some(&api_cookie), &api_token));
        assert!(auth.valid_session(None, &api_token));
        assert!(auth.matches_configured_key(Some("fixture-key")));
        assert!(!auth.matches_configured_key(Some(&api_token)));
        auth.sessions
            .lock()
            .unwrap()
            .get_mut(&api_cookie)
            .unwrap()
            .1 = Instant::now();
        assert!(!auth.valid_session(None, &api_token));
    }
}

#[cfg(test)]
mod auth_tests {
    use super::*;

    #[test]
    fn key_only_is_a_valid_configuration() {
        let auth = Management::new(WebUi {
            api_key: Some("fixture-key".to_owned()),
            ..WebUi::default()
        })
        .unwrap();
        assert!(auth.configured());
        assert!(!auth.has_basic());
        for api_key in ["", " "] {
            assert!(Management::new(WebUi {
                api_key: Some(api_key.to_owned()),
                ..WebUi::default()
            })
            .is_err());
        }
    }

    #[test]
    fn decoded_legacy_parameters_recognize_percent_encoded_actions() {
        let values = parameters("action=event%73&token=abc").unwrap();
        assert_eq!(values.get("action").map(String::as_str), Some("events"));
        let values = parameters("token=abc").unwrap();
        let mut form = parameters("action=events&timeout=0").unwrap();
        form.extend(values);
        assert_eq!(form.get("action").map(String::as_str), Some("events"));
    }

    #[test]
    fn basic_configuration_requires_complete_valid_credentials() {
        let config = |login: Option<&str>, password: Option<&str>, hash: Option<&str>| WebUi {
            login: login.map(str::to_owned),
            password: password.map(str::to_owned),
            password_hash: hash.map(str::to_owned),
            ..WebUi::default()
        };
        for invalid in [
            config(Some("user"), None, None),
            config(None, Some("fixture-password"), None),
            config(Some(""), Some("fixture-password"), None),
            config(Some("user"), Some(""), None),
            config(Some("user:other"), Some("fixture-password"), None),
            config(Some("user"), None, Some("not-a-digest")),
        ] {
            assert!(Management::new(invalid).is_err());
        }
        let valid = config(Some("user"), Some("fixture-password"), None);
        assert!(Management::new(valid).unwrap().has_basic());
        let digest = hex::encode(Sha256::digest(b"fixture-password"));
        let valid = config(Some("user"), None, Some(&digest));
        assert!(Management::new(valid).unwrap().has_basic());
    }
}
