// SPDX-License-Identifier: MPL-2.0

/// The ordinary Win32 filename namespace, not a byte-rewriting codec.
/// Keep protocol bytes intact and defer native alias checks to directory I/O.
pub(crate) fn windows_component_error(name: &[u8], limit: usize) -> Option<&'static str> {
    let Ok(text) = std::str::from_utf8(name) else {
        return Some("non-UTF-8 component");
    };
    if text.is_empty()
        || matches!(text, "." | "..")
        || text
            .chars()
            .any(|ch| ch < '\u{20}' || "<>:\"/\\|?*".contains(ch))
    {
        return Some("invalid Windows filename character or component");
    }
    if text.ends_with([' ', '.']) {
        return Some("trailing space or dot");
    }
    // DOS names remain reserved when followed by an extension; Win32 also
    // recognizes the ISO-8859-1 superscript digits in COM/LPT names.
    let stem = text
        .split('.')
        .next()
        .unwrap()
        .trim_end_matches(' ')
        .to_ascii_uppercase();
    if matches!(
        stem.as_str(),
        "CON" | "PRN" | "AUX" | "NUL" | "CONIN$" | "CONOUT$"
    ) || stem
        .strip_prefix("COM")
        .or_else(|| stem.strip_prefix("LPT"))
        .is_some_and(|suffix| suffix.chars().count() == 1 && "123456789¹²³".contains(suffix))
    {
        return Some("reserved Windows device name");
    }
    if text.encode_utf16().count() > limit {
        return Some("component exceeds destination UTF-16 name limit");
    }
    None
}
