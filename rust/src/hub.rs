// SPDX-License-Identifier: MPL-2.0

//! Self-hosted service discovery and rendezvous services.

#[cfg(unix)]
use std::net::UdpSocket;
use std::net::{SocketAddr, TcpListener};
use std::thread;
use std::time::Duration;

use crate::management_http::{Header, Method, Request, Response, Server};
use anyhow::{anyhow, ensure, Context, Result};
use clap::Args;
use data_encoding::BASE64;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use crate::{crypto::random, dht::Dht, links, relay, tracker};

const PAGE: &[u8] = include_bytes!("../assets/link.html");
const STYLE: &[u8] = include_bytes!("../assets/link.css");
const SCRIPT: &[u8] = include_bytes!("../assets/link.js");

/// Options for a self-hosted Rustle Sync hub.
#[derive(Args)]
pub struct Hub {
    #[arg(long, default_value = "0.0.0.0:3000")]
    tracker: String,
    #[arg(long, default_value = "0.0.0.0:3001")]
    relay: String,
    #[arg(long, default_value = "127.0.0.1:8080")]
    conf: String,
    #[arg(long)]
    dht: Option<String>,
    #[arg(long)]
    public_host: Option<String>,
    #[arg(long)]
    public_host6: Option<String>,
    #[arg(long, default_value_t = 3600)]
    refresh: u64,
    #[arg(long, default_value_t = 600.0)]
    peer_ttl: f64,
    #[arg(long)]
    no_tracker: bool,
    #[arg(long)]
    no_relay: bool,
    #[arg(long)]
    no_conf: bool,
    #[arg(long, default_value = "/link")]
    link_path: String,
    #[arg(long)]
    no_link: bool,
    #[arg(long)]
    verbose: bool,
}

/// Run a Tracker, relay and synchronization configuration server.
pub fn serve(args: Hub) -> Result<()> {
    links::link_path(&args.link_path)?;
    ensure!(
        !matches!(
            args.link_path.trim_end_matches('/'),
            "/sync.conf" | "/link.js" | "/link.css"
        ),
        "link landing path is reserved by the hub"
    );
    ensure!(
        args.peer_ttl.is_finite() && (0.0..=86400.0 * 365.0).contains(&args.peer_ttl),
        "invalid Tracker peer TTL"
    );
    let dht = args
        .dht
        .as_deref()
        .map(|address| {
            let address: SocketAddr = address.parse()?;
            Dht::new(
                {
                    #[cfg(unix)]
                    {
                        UdpSocket::bind(address)?
                    }
                    #[cfg(windows)]
                    {
                        crate::udp_listener::bind_udp(address)?
                    }
                },
                random(),
                &[],
                Duration::from_secs(60),
                Duration::from_secs_f64(args.peer_ttl),
                Duration::from_secs(2),
            )
        })
        .transpose()?;
    #[cfg(unix)]
    let tracker = (!args.no_tracker)
        .then(|| crate::tcp_listener::bind_tcp(&args.tracker, true))
        .transpose()?;
    #[cfg(windows)]
    let (tracker, tracker_endpoint) = if args.no_tracker {
        (None, None)
    } else {
        // A Tracker advertises one service port for TCP and uTP. Reserve
        // both before starting workers or exposing /sync.conf on Windows.
        let (tcp, udp) =
            crate::tcp_listener::bind_tracker(&args.tracker, crate::utp::Endpoint::bind)?;
        (Some(tcp), Some(udp))
    };
    let relay = (!args.no_relay)
        .then(|| crate::tcp_listener::bind_tcp(&args.relay, true))
        .transpose()?;
    let http = (!args.no_conf)
        .then(|| {
            #[cfg(unix)]
            {
                Server::http(&args.conf)
            }
            #[cfg(windows)]
            {
                let listener = crate::tcp_listener::bind_tcp(&args.conf, true)?;
                Server::from_listener(listener, None)
            }
        })
        .transpose()
        .map_err(|error| anyhow!("cannot start hub HTTP server: {error}"))?;
    ensure!(
        tracker.is_some() || relay.is_some() || http.is_some() || dht.is_some(),
        "enable at least one hub service"
    );
    let entries = |listener: Option<&TcpListener>| -> Result<Vec<Value>> {
        listener
            .into_iter()
            .map(|server| Ok(endpoint(server.local_addr()?, &args)))
            .collect()
    };
    let mut config = json!({"trackers": entries(tracker.as_ref())?, "relays": entries(relay.as_ref())?,
        "refresh": args.refresh});
    if let Some(dht) = dht {
        let address = dht.endpoint();
        config["dht_nodes"] = json!([endpoint(address, &args)]);
        eprintln!("DHT UDP {address}");
        thread::spawn(move || {
            if let Err(error) = dht.run(
                || (0, false),
                std::collections::BTreeSet::new,
                Vec::new,
                |_| {},
                |_, _| {},
            ) {
                eprintln!("DHT stopped: {error:#}");
            }
        });
    }
    let config = config.to_string().into_bytes();
    if let Some(listener) = tracker {
        let ttl = Duration::from_secs_f64(args.peer_ttl);
        eprintln!("Tracker TCP {}", listener.local_addr()?);
        thread::spawn(move || {
            #[cfg(unix)]
            let result = tracker::serve(listener, ttl, true);
            #[cfg(windows)]
            let result = tracker::serve_with_endpoint(listener, ttl, tracker_endpoint);
            if let Err(error) = result {
                eprintln!("Tracker stopped: {error:#}");
            }
        });
    }
    if let Some(listener) = relay {
        eprintln!("Relay TCP {}", listener.local_addr()?);
        thread::spawn(move || {
            if let Err(error) = relay::serve(listener) {
                eprintln!("Relay stopped: {error:#}");
            }
        });
    }
    if let Some(http) = http {
        let address = http.server_addr().to_ip().context("invalid hub listener")?;
        eprintln!("Hub HTTP http://{address}/sync.conf");
        let csp = format!(
            "default-src 'none'; script-src 'sha256-{}'; style-src 'sha256-{}'; base-uri 'none'; frame-ancestors 'none'; form-action 'none'",
            BASE64.encode(&Sha256::digest(SCRIPT)), BASE64.encode(&Sha256::digest(STYLE)),
        );
        for req in http.incoming_requests() {
            if args.verbose {
                eprintln!(
                    "Hub {} {}",
                    req.method(),
                    req.url().split('?').next().unwrap_or_default()
                );
            }
            respond(req, &config, &args, &csp);
        }
        return Ok(());
    }
    loop {
        thread::park();
    }
}

fn endpoint(address: SocketAddr, args: &Hub) -> Value {
    let default = match address {
        SocketAddr::V4(addr) if addr.ip().is_unspecified() => "127.0.0.1".to_owned(),
        SocketAddr::V6(addr) if addr.ip().is_unspecified() => "::1".to_owned(),
        _ => address.ip().to_string(),
    };
    let host = args
        .public_host
        .as_deref()
        .unwrap_or(&default)
        .trim_matches(['[', ']']);
    let mut value = if host.contains(':') {
        json!({"addr6": format!("[{host}]:{}", address.port())})
    } else {
        json!({"addr": format!("{host}:{}", address.port())})
    };
    if let Some(host) = &args.public_host6 {
        value["addr6"] = json!(format!(
            "[{}]:{}",
            host.trim_matches(['[', ']']),
            address.port()
        ));
    }
    value
}

fn respond(request: Request, config: &[u8], args: &Hub, csp: &str) {
    let (path, query) = request
        .url()
        .split_once('?')
        .map_or((request.url(), false), |(path, _)| (path, true));
    let landing = !args.no_link
        && (matches!(
            path.trim_end_matches('/'),
            "" | "/link" | "/link.css" | "/link.js"
        ) || path.trim_end_matches('/') == args.link_path.trim_end_matches('/'))
        && links::link_path(path).is_ok();
    let (status, content, data): (u16, _, &[u8]) =
        if !matches!(request.method(), Method::Get | Method::Head) {
            (405, "text/plain", b"")
        } else if path == "/sync.conf" {
            (200, "application/x-www-form-urlencoded", config)
        } else if !landing {
            (404, "text/plain", b"")
        } else if query {
            (400, "text/plain", b"")
        } else {
            match path {
                "/link.css" => (200, "text/css; charset=utf-8", STYLE),
                "/link.js" => (200, "text/javascript; charset=utf-8", SCRIPT),
                _ => (200, "text/html; charset=utf-8", PAGE),
            }
        };
    let mut response = Response::from_data(data.to_vec()).with_status_code(status);
    let mut headers = vec![
        ("Content-Type", content),
        ("Cache-Control", "no-store"),
        ("Referrer-Policy", "no-referrer"),
    ];
    if landing {
        headers.extend([
            ("X-Content-Type-Options", "nosniff"),
            ("Content-Security-Policy", csp),
        ]);
    }
    for (name, value) in headers {
        if let Ok(header) = Header::from_bytes(name, value) {
            response.add_header(header);
        }
    }
    let _ = request.respond(response);
}
