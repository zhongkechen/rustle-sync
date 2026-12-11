// SPDX-License-Identifier: MPL-2.0

use anyhow::{ensure, Context, Result};
use url::{form_urlencoded, Url};

use crate::crypto::ShareKey;

pub(crate) struct FolderLink {
    pub(crate) name: Option<String>,
    pub(crate) key: ShareKey,
    pub(crate) hosts: Vec<String>,
}

pub(crate) fn link_path(path: &str) -> Result<()> {
    ensure!(
        path.starts_with('/')
            && path.len() <= 4096
            && !path.contains("//")
            && !path
                .bytes()
                .any(|value| value <= b' ' || matches!(value, b'?' | b'#' | b'\\')),
        "invalid link landing path"
    );
    for segment in path.split('/') {
        let decoded = form_urlencoded::parse(&[b"x=", segment.as_bytes()].concat())
            .next()
            .context("invalid link path")?
            .1
            .into_owned();
        ensure!(
            !matches!(decoded.as_str(), "." | "..")
                && !decoded
                    .bytes()
                    .any(|value| value <= 31 || matches!(value, b'/' | b'\\' | b'%' | 127)),
            "invalid link path segment"
        );
    }
    Ok(())
}

pub(crate) fn valid_hosts(hosts: impl IntoIterator<Item = String>) -> Result<Vec<String>> {
    let mut result = Vec::new();
    for host in hosts {
        let host = host.trim();
        if host.is_empty() {
            continue;
        }
        let (name, port) = host
            .rsplit_once(':')
            .context("expected host:port address")?;
        if name.starts_with('[') {
            ensure!(
                name.strip_prefix('[')
                    .and_then(|name| name.strip_suffix(']'))
                    .is_some_and(|address| address.parse::<std::net::Ipv6Addr>().is_ok()),
                "invalid IPv6 peer address"
            );
        } else {
            ensure!(
                !name.is_empty()
                    && name.len() <= 253
                    && name
                        .bytes()
                        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-')),
                "invalid peer hostname"
            );
        }
        ensure!(port.parse::<u16>()? != 0, "invalid peer port");
        if !result.iter().any(|existing| existing == host) {
            result.push(host.to_owned());
        }
    }
    ensure!(result.len() <= 64, "too many link peers");
    Ok(result)
}

pub(crate) fn base(value: &str) -> Result<Url> {
    let value = if value.contains("://") {
        value.to_owned()
    } else {
        format!("https://{value}")
    };
    ensure!(
        !value
            .chars()
            .any(|ch| ch.is_whitespace() || ch.is_control() || matches!(ch, '?' | '#' | '\\')),
        "invalid link URL"
    );
    let mut url = Url::parse(&value)?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.port() != Some(0),
        "invalid link origin"
    );
    match value
        .split("://")
        .nth(1)
        .and_then(|rest| rest.split_once('/'))
    {
        Some((_, path)) => link_path(&format!("/{path}"))?,
        None => url.set_path("/link"),
    }
    Ok(url)
}

pub(crate) fn create(base: &Url, kind: &str, fields: &[(&str, &str)]) -> Result<String> {
    let mut fragment = form_urlencoded::Serializer::new(String::new());
    fragment.append_pair("r", kind);
    fragment.extend_pairs(fields.iter().copied());
    let mut url = base.clone();
    url.set_fragment(Some(&fragment.finish()));
    ensure!(url.as_str().len() <= 8192, "share link exceeds size limit");
    Ok(url.into())
}

pub(crate) fn parse_folder(value: &str) -> Result<FolderLink> {
    ensure!(value.len() <= 8192, "share link exceeds size limit");
    let url = Url::parse(value.trim())?;
    ensure!(
        matches!(url.scheme(), "http" | "https")
            && url.has_host()
            && url.username().is_empty()
            && url.password().is_none()
            && url.query().is_none(),
        "invalid folder link"
    );
    let mut fields = std::collections::BTreeMap::new();
    for (name, value) in form_urlencoded::parse(
        url.fragment()
            .context("folder link has no fragment")?
            .as_bytes(),
    ) {
        ensure!(
            matches!(&*name, "r" | "s" | "f" | "h") && fields.insert(name, value).is_none(),
            "invalid folder link fields"
        );
    }
    ensure!(
        fields.get("r").map(|kind| &**kind) == Some("folder"),
        "expected a folder link"
    );
    let key = ShareKey::parse(fields.get("s").context("missing folder key")?)?;
    ensure!(
        !matches!(key.kind, b'F' | b'M'),
        "this share cannot join through folder links"
    );
    let name = fields
        .remove("f")
        .map(|name| name.into_owned())
        .filter(|name| !name.is_empty());
    let hosts = valid_hosts(
        fields
            .get("h")
            .into_iter()
            .flat_map(|hosts| hosts.split(','))
            .map(str::to_owned),
    )?;
    Ok(FolderLink { name, key, hosts })
}
