// SPDX-License-Identifier: MPL-2.0

#[cfg(target_os = "linux")]
use std::fs;
use std::io::Read;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket};
use std::sync::{atomic::Ordering, Arc};
use std::thread;
use std::time::{Duration, Instant};

use anyhow::{ensure, Context, Result};
use roxmltree::Document;
use serde::Deserialize;
use url::Url;

use super::{Config, Node};

const SERVICES: [&str; 4] = [
    "urn:schemas-upnp-org:service:WANIPConnection:2",
    "urn:schemas-upnp-org:service:WANIPConnection:1",
    "urn:schemas-upnp-org:service:WANPPPConnection:2",
    "urn:schemas-upnp-org:service:WANPPPConnection:1",
];

#[derive(Deserialize)]
#[serde(untagged)]
pub(super) enum SsdpAddress {
    Text(String),
    Pair((Ipv4Addr, u16)),
}

pub(super) struct PortMapper {
    ssdp: SocketAddr,
    natpmp: Option<SocketAddr>,
    timeout: Duration,
    lease: u32,
    agent: ureq::Agent,
}

#[derive(Clone)]
pub(super) struct Mapping {
    pub(super) ip: Ipv4Addr,
    pub(super) port: u16,
    pub(super) lease: u32,
    router: Router,
}

#[derive(Clone, PartialEq, Eq)]
enum Router {
    Upnp { url: Url, service: &'static str },
    NatPmp(SocketAddr),
}

impl Mapping {
    pub(super) fn protocol(&self) -> &'static str {
        match self.router {
            Router::Upnp { .. } => "upnp",
            Router::NatPmp(_) => "natpmp",
        }
    }
}

impl PortMapper {
    pub(super) fn new(config: &Config) -> Result<Option<Self>> {
        if !config.use_upnp.unwrap_or(false) {
            return Ok(None);
        }
        let seconds = config.upnp_timeout.unwrap_or(2.0);
        let lease = config.upnp_lease_duration.unwrap_or(3600);
        ensure!(
            (0.1..=60.0).contains(&seconds) && lease > 0,
            "invalid port mapping timeout or lease"
        );
        let timeout = Duration::from_secs_f64(seconds);
        let ssdp = match config.upnp_ssdp_address.as_ref() {
            None => SocketAddr::from(([239, 255, 255, 250], 1900)),
            Some(SsdpAddress::Text(value)) => value.parse()?,
            Some(SsdpAddress::Pair(address)) => SocketAddr::from(*address),
        };
        ensure!(ssdp.is_ipv4(), "UPnP SSDP requires an IPv4 address");
        let natpmp = config
            .natpmp_gateway
            .or_else(default_gateway)
            .map(|gateway| SocketAddr::from((gateway, config.natpmp_port.unwrap_or(5351))));
        let agent: ureq::Agent = ureq::Agent::config_builder()
            .timeout_global(Some(timeout))
            .max_redirects(0)
            .proxy(None)
            .tls_config(
                ureq::tls::TlsConfig::builder()
                    .provider(ureq::tls::TlsProvider::NativeTls)
                    .root_certs(ureq::tls::RootCerts::PlatformVerifier)
                    .build(),
            )
            .build()
            .into();
        Ok(Some(Self {
            ssdp,
            natpmp,
            timeout,
            lease,
            agent,
        }))
    }

    pub(super) fn run(self, node: Arc<Node>) {
        let mut mapping: Option<Mapping> = None;
        let mut next = Instant::now();
        let mut network = node.network_reloads.load(Ordering::Acquire);
        let internal = node.peer_endpoint.port();
        let desired = if node.external_port != 0 {
            node.external_port
        } else {
            internal
        };
        while !node.stopping.load(Ordering::Acquire) {
            let current = node.network_reloads.load(Ordering::Acquire);
            if current != network {
                network = current;
                next = Instant::now();
            }
            if Instant::now() >= next {
                let result = if let Some(prior) = &mapping {
                    self.map(&prior.router, internal, prior.port, node.peer_endpoint.ip())
                } else {
                    self.discover(node.peer_endpoint.ip())
                        .and_then(|router| {
                            self.map(&router, internal, desired, node.peer_endpoint.ip())
                                .ok()
                        })
                        .or_else(|| {
                            self.natpmp.and_then(|address| {
                                self.map(
                                    &Router::NatPmp(address),
                                    internal,
                                    desired,
                                    node.peer_endpoint.ip(),
                                )
                                .ok()
                            })
                        })
                        .context("no UPnP or NAT-PMP mapping available")
                };
                match result {
                    Ok(current) => {
                        next = Instant::now()
                            + Duration::from_secs(u64::from(current.lease / 2).max(1));
                        if let Some(prior) = mapping.replace(current.clone()) {
                            if prior.router != current.router || prior.port != current.port {
                                node.log(self.unmap(&prior, internal));
                            }
                        }
                        *node.mapping.lock().unwrap() = Some(current);
                    }
                    Err(error) => {
                        node.log(Err(error));
                        if let Some(prior) = mapping.take() {
                            node.log(self.unmap(&prior, internal));
                            *node.mapping.lock().unwrap() = None;
                        }
                        next = Instant::now() + Duration::from_secs(10);
                    }
                }
            }
            thread::sleep(Duration::from_millis(100));
        }
        if let Some(mapping) = mapping {
            node.log(self.unmap(&mapping, internal));
        }
    }

    fn discover(&self, address: IpAddr) -> Option<Router> {
        let ipv4 = match address {
            IpAddr::V4(ip) => ip,
            IpAddr::V6(_) => Ipv4Addr::UNSPECIFIED,
        };
        let socket = UdpSocket::bind((ipv4, 0)).ok()?;
        socket.set_multicast_ttl_v4(2).ok()?;
        if !ipv4.is_unspecified() {
            rustix::net::sockopt::set_ip_multicast_if(&socket, &ipv4).ok()?;
        }
        for service in [
            "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
            "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
            "ssdp:all",
        ] {
            let query = format!("M-SEARCH * HTTP/1.1\r\nHOST: {}\r\nMAN: \"ssdp:discover\"\r\nMX: 1\r\nST: {}\r\n\r\n", self.ssdp, service);
            let _ = socket.send_to(query.as_bytes(), self.ssdp);
        }
        let deadline = Instant::now() + self.timeout;
        let mut buffer = [0; 4096];
        for _ in 0..32 {
            let left = deadline.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            socket.set_read_timeout(Some(left)).ok()?;
            let (length, source) = socket.recv_from(&mut buffer).ok()?;
            let reply = String::from_utf8_lossy(&buffer[..length]);
            let location = reply
                .lines()
                .filter_map(|line| line.split_once(':'))
                .find(|(name, _)| name.trim().eq_ignore_ascii_case("location"));
            if let Some((_, value)) = location {
                if let Ok(router) = self.upnp_router(value.trim(), source.ip()) {
                    return Some(router);
                }
            }
        }
        None
    }

    fn upnp_router(&self, location: &str, source: IpAddr) -> Result<Router> {
        let location = Url::parse(location)?;
        ensure!(
            matches!(location.scheme(), "http" | "https")
                && location.username().is_empty()
                && location.password().is_none()
                && location
                    .host_str()
                    .and_then(|host| host.parse::<IpAddr>().ok())
                    == Some(source),
            "UPnP description host differs from the responding gateway"
        );
        let description = read(self.agent.get(location.as_str()).call()?, 256 * 1024)?;
        let document = Document::parse(&description)?;
        for service in SERVICES {
            for entry in document
                .descendants()
                .filter(|element| element.has_tag_name("service"))
            {
                let field = |name| {
                    entry
                        .children()
                        .find(|node| node.has_tag_name(name))
                        .and_then(|node| node.text())
                        .map(str::trim)
                };
                if field("serviceType") == Some(service) {
                    if let Some(control) = field("controlURL") {
                        let url = location.join(control)?;
                        ensure!(
                            url.origin() == location.origin()
                                && url.username().is_empty()
                                && url.password().is_none(),
                            "UPnP control URL leaves the responding gateway"
                        );
                        return Ok(Router::Upnp { url, service });
                    }
                }
            }
        }
        anyhow::bail!("gateway has no compatible UPnP service")
    }

    fn map(
        &self,
        router: &Router,
        internal: u16,
        external: u16,
        address: IpAddr,
    ) -> Result<Mapping> {
        let (ip, port, lease) = match router {
            Router::Upnp { url, service } => {
                let response = self.soap(url, service, "GetExternalIPAddress", &[])?;
                let ip = Document::parse(&response)?
                    .descendants()
                    .find(|element| element.has_tag_name("NewExternalIPAddress"))
                    .and_then(|element| element.text())
                    .context("UPnP response omitted the external IP")?
                    .trim()
                    .parse()?;
                let local = match address {
                    IpAddr::V4(address) if !address.is_unspecified() => address,
                    _ => {
                        let host: Ipv4Addr =
                            url.host_str().context("missing gateway host")?.parse()?;
                        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
                        socket.connect((host, url.port_or_known_default().unwrap_or(80)))?;
                        let IpAddr::V4(local) = socket.local_addr()?.ip() else {
                            unreachable!()
                        };
                        local
                    }
                };
                self.soap(
                    url,
                    service,
                    "AddPortMapping",
                    &[
                        ("NewRemoteHost", ""),
                        ("NewExternalPort", &external.to_string()),
                        ("NewProtocol", "TCP"),
                        ("NewInternalPort", &internal.to_string()),
                        ("NewInternalClient", &local.to_string()),
                        ("NewEnabled", "1"),
                        ("NewPortMappingDescription", "rustle-sync"),
                        ("NewLeaseDuration", &self.lease.to_string()),
                    ],
                )?;
                (ip, external, self.lease)
            }
            Router::NatPmp(gateway) => {
                let ip = self.exchange(*gateway, &[0, 0], 128, 12)?;
                let (port, lease) = self.natpmp_map(*gateway, internal, external, self.lease)?;
                ensure!(port != 0 && lease != 0, "NAT-PMP refused the mapping");
                (
                    Ipv4Addr::from(<[u8; 4]>::try_from(&ip[8..12])?),
                    port,
                    lease,
                )
            }
        };
        Ok(Mapping {
            ip,
            port,
            lease,
            router: router.clone(),
        })
    }

    fn unmap(&self, mapping: &Mapping, internal: u16) -> Result<()> {
        match &mapping.router {
            Router::Upnp { url, service } => {
                self.soap(
                    url,
                    service,
                    "DeletePortMapping",
                    &[
                        ("NewRemoteHost", ""),
                        ("NewExternalPort", &mapping.port.to_string()),
                        ("NewProtocol", "TCP"),
                    ],
                )?;
            }
            Router::NatPmp(gateway) => {
                self.natpmp_map(*gateway, internal, 0, 0)?;
            }
        }
        Ok(())
    }

    fn soap(
        &self,
        url: &Url,
        service: &str,
        action: &str,
        args: &[(&str, &str)],
    ) -> Result<String> {
        use std::fmt::Write;
        let mut body = format!("<s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\"><s:Body><u:{action} xmlns:u=\"{service}\">");
        for (name, value) in args {
            write!(body, "<{name}>{value}</{name}>")?;
        }
        write!(body, "</u:{action}></s:Body></s:Envelope>")?;
        read(
            self.agent
                .post(url.as_str())
                .header_raw("Content-Type", b"text/xml; charset=\"utf-8\"")
                .header_raw("SOAPAction", format!("\"{service}#{action}\"").as_bytes())
                .send(body.as_str())?,
            65536,
        )
    }

    fn natpmp_map(
        &self,
        gateway: SocketAddr,
        internal: u16,
        external: u16,
        lease: u32,
    ) -> Result<(u16, u32)> {
        let mut query = [0; 12];
        query[1] = 2;
        query[4..6].copy_from_slice(&internal.to_be_bytes());
        query[6..8].copy_from_slice(&external.to_be_bytes());
        query[8..12].copy_from_slice(&lease.to_be_bytes());
        let reply = self.exchange(gateway, &query, 130, 16)?;
        ensure!(
            u16::from_be_bytes(reply[8..10].try_into()?) == internal,
            "NAT-PMP response used a different internal port"
        );
        Ok((
            u16::from_be_bytes(reply[10..12].try_into()?),
            u32::from_be_bytes(reply[12..16].try_into()?),
        ))
    }

    fn exchange(
        &self,
        gateway: SocketAddr,
        query: &[u8],
        opcode: u8,
        size: usize,
    ) -> Result<[u8; 16]> {
        let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
        socket.set_read_timeout(Some(self.timeout))?;
        socket.connect(gateway)?;
        socket.send(query)?;
        let mut buffer = [0; 32];
        let length = socket.recv(&mut buffer)?;
        ensure!(
            length == size && buffer[..4] == [0, opcode, 0, 0],
            "invalid NAT-PMP response"
        );
        Ok(buffer[..16].try_into()?)
    }
}

fn read(response: ureq::http::Response<ureq::Body>, limit: usize) -> Result<String> {
    let mut text = String::new();
    response
        .into_body()
        .into_reader()
        .take((limit + 1) as u64)
        .read_to_string(&mut text)?;
    ensure!(text.len() <= limit, "UPnP document exceeds the size limit");
    Ok(text)
}

#[cfg(target_os = "linux")]
pub(super) fn default_gateway() -> Option<Ipv4Addr> {
    let route = fs::read_to_string("/proc/net/route").ok()?;
    route
        .lines()
        .skip(1)
        .filter_map(|line| {
            let mut row = line.split_ascii_whitespace();
            row.next()?;
            let destination = row.next()?;
            let gateway = u32::from_str_radix(row.next()?, 16).ok()?;
            let flags = u32::from_str_radix(row.next()?, 16).ok()?;
            (destination == "00000000" && flags & 3 == 3 && gateway != 0)
                .then_some(Ipv4Addr::from(gateway.to_le_bytes()))
        })
        .next()
}

#[cfg(target_os = "macos")]
mod darwin_route {
    use std::ffi::{c_char, c_void, CStr};
    use std::net::Ipv4Addr;
    use std::ptr;

    type CFAllocatorRef = *const c_void;
    type CFTypeRef = *const c_void;
    type CFStringRef = *const c_void;
    type CFDictionaryRef = *const c_void;
    type CFIndex = isize;
    type CFTypeID = usize;

    const CF_STRING_ENCODING_UTF8: u32 = 0x0800_0100;

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        fn CFStringCreateWithBytes(
            alloc: CFAllocatorRef,
            bytes: *const u8,
            num_bytes: CFIndex,
            encoding: u32,
            is_external_representation: u8,
        ) -> CFStringRef;
        fn CFGetTypeID(cf: CFTypeRef) -> CFTypeID;
        fn CFDictionaryGetTypeID() -> CFTypeID;
        fn CFStringGetTypeID() -> CFTypeID;
        fn CFDictionaryGetValue(dict: CFDictionaryRef, key: CFTypeRef) -> CFTypeRef;
        fn CFStringGetCString(
            string: CFStringRef,
            buffer: *mut c_char,
            buffer_size: CFIndex,
            encoding: u32,
        ) -> u8;
        fn CFRelease(cf: CFTypeRef);
    }

    #[link(name = "SystemConfiguration", kind = "framework")]
    extern "C" {
        fn SCDynamicStoreCopyValue(store: *const c_void, key: CFStringRef) -> CFTypeRef;
    }

    fn cf_string(text: &str) -> Option<CFStringRef> {
        let bytes = text.as_bytes();
        // SAFETY: bytes is a valid UTF-8 slice for the duration of the call.
        let value = unsafe {
            CFStringCreateWithBytes(
                ptr::null(),
                bytes.as_ptr(),
                bytes.len() as CFIndex,
                CF_STRING_ENCODING_UTF8,
                0,
            )
        };
        (!value.is_null()).then_some(value)
    }

    fn dict_string(dict: CFDictionaryRef, key: &str) -> Option<String> {
        let cf_key = cf_string(key)?;
        // SAFETY: dict is a validated CFDictionaryRef and cf_key is a valid CFStringRef.
        let raw = unsafe { CFDictionaryGetValue(dict, cf_key) };
        unsafe { CFRelease(cf_key) };
        if raw.is_null() {
            return None;
        }
        // SAFETY: raw is a non-null CFTypeRef borrowed from dict.
        if unsafe { CFGetTypeID(raw) != CFStringGetTypeID() } {
            return None;
        }
        let mut buf = [0u8; 256];
        let ok = unsafe {
            CFStringGetCString(
                raw,
                buf.as_mut_ptr().cast::<c_char>(),
                buf.len() as CFIndex,
                CF_STRING_ENCODING_UTF8,
            )
        };
        if ok == 0 {
            return None;
        }
        let cstr = unsafe { CStr::from_ptr(buf.as_ptr().cast::<c_char>()) };
        cstr.to_str().ok().map(str::to_owned)
    }

    pub(super) fn ipv4_state() -> Option<(Option<Ipv4Addr>, Option<String>, Option<String>)> {
        let key = cf_string("State:/Network/Global/IPv4")?;
        // SAFETY: Passing NULL for store uses a temporary dynamic store session per Apple docs.
        let value = unsafe { SCDynamicStoreCopyValue(ptr::null(), key) };
        unsafe { CFRelease(key) };
        if value.is_null() {
            return None;
        }
        let result = if unsafe { CFGetTypeID(value) == CFDictionaryGetTypeID() } {
            let router = dict_string(value, "Router").and_then(|s| s.parse::<Ipv4Addr>().ok());
            let interface = dict_string(value, "PrimaryInterface");
            let service = dict_string(value, "PrimaryService");
            Some((router, interface, service))
        } else {
            None
        };
        unsafe { CFRelease(value) };
        result
    }
}

#[cfg(target_os = "macos")]
pub(super) fn default_gateway() -> Option<Ipv4Addr> {
    darwin_route::ipv4_state().and_then(|(router, _, _)| router)
}

#[cfg(target_os = "macos")]
pub(super) fn route_snapshot() -> Option<Vec<u8>> {
    let (router, interface, service) = darwin_route::ipv4_state()?;
    let mut out = Vec::new();
    if let Some(ip) = router {
        out.extend_from_slice(&ip.octets());
    }
    out.push(0);
    if let Some(iface) = interface {
        out.extend_from_slice(iface.as_bytes());
    }
    out.push(0);
    if let Some(svc) = service {
        out.extend_from_slice(svc.as_bytes());
    }
    Some(out)
}

#[cfg(not(any(target_os = "linux", target_os = "macos", windows)))]
pub(super) fn default_gateway() -> Option<Ipv4Addr> {
    None
}

#[cfg(windows)]
pub(super) fn default_gateway() -> Option<Ipv4Addr> {
    crate::windows_adapters::native::default_gateway()
}
