// SPDX-License-Identifier: MPL-2.0

//! Lexical policy for ordinary fully-qualified Win32 server paths. This is
//! not a file identity or containment check; native handles must enforce
//! those independently before any filesystem operation.

use crate::windows_names::windows_component_error;

pub(crate) fn valid_windows_directory_component(name: &str) -> bool {
    windows_component_error(name.as_bytes(), 255).is_none()
}

pub(crate) fn windows_server_path(raw: &str) -> Result<String, String> {
    let text = raw.replace('/', "\\");
    if text.starts_with("\\\\?\\") || text.starts_with("\\\\.\\") {
        return Err("Device or extended namespace paths are not supported".into());
    }
    let (root, mut components, unc) = if let Some(rest) = text.strip_prefix("\\\\") {
        let parts: Vec<&str> = rest.split('\\').collect();
        if parts.len() < 2 || parts[0].is_empty() || parts[1].is_empty() {
            return Err("UNC path requires both server and share".into());
        }
        (format!("\\\\{}\\{}", parts[0], parts[1]), parts, true)
    } else if text.as_bytes().get(1) == Some(&b':') && text.as_bytes()[0].is_ascii_alphabetic() {
        if text.as_bytes().get(2) != Some(&b'\\') {
            return Err("Drive-relative path is not fully qualified".into());
        }
        (text[..3].to_owned(), text[3..].split('\\').collect(), false)
    } else {
        return Err("Expected a fully qualified Windows server path".into());
    };
    if components.last() == Some(&"") {
        components.pop();
    }
    for component in &components {
        if let Some(reason) = windows_component_error(component.as_bytes(), 255) {
            return Err(format!("Invalid Windows path component: {reason}"));
        }
    }
    let suffix = if unc {
        &components[2..]
    } else {
        &components[..]
    };
    if unc && !suffix.is_empty() {
        Ok(format!("{root}\\{}", suffix.join("\\")))
    } else {
        Ok(format!("{root}{}", suffix.join("\\")))
    }
}

/// Convert only ordinary drive/UNC forms emitted by native canonicalize.
pub(crate) fn windows_display_path(raw: &str) -> Result<String, String> {
    if let Some(tail) = raw.strip_prefix("\\\\?\\") {
        if tail
            .get(..4)
            .is_some_and(|s| s.eq_ignore_ascii_case("UNC\\"))
        {
            return windows_server_path(&format!("\\\\{}", &tail[4..]));
        }
        if tail.as_bytes().get(1..3) != Some(b":\\") {
            return Err("Device or extended namespace paths are not supported".into());
        }
        return windows_server_path(tail);
    }
    windows_server_path(raw)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn windows_server_path_vectors() {
        assert!(valid_windows_directory_component("New reports"));
        assert!(!valid_windows_directory_component("C:reports"));
        assert!(!valid_windows_directory_component("CON"));
        // Use the canonical fixture embedded in the Rust source package; it
        // must also work in staged native bootstrap and packaged builds.
        let cases: serde_json::Value =
            serde_json::from_str(include_str!("../windows-server-paths.json")).unwrap();
        for (kind, parser) in [
            (
                "input",
                windows_server_path as fn(&str) -> Result<String, String>,
            ),
            ("display", windows_display_path),
        ] {
            for case in cases[kind].as_array().unwrap() {
                let actual = parser(case["input"].as_str().unwrap());
                if let Some(expected) = case["output"].as_str() {
                    assert_eq!(actual.as_deref(), Ok(expected), "{}", case["label"]);
                    assert_eq!(windows_server_path(expected).as_deref(), Ok(expected));
                } else {
                    assert!(actual.is_err(), "{}", case["label"]);
                }
            }
        }
    }
}
