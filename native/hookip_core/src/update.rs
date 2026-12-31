//! Update-check engine: version rules, GitHub release JSON parsing,
//! arch/checksum asset selection, and a WinInet HTTPS fetcher.
//!
//! The Python updater used `urllib`/`http.client`, which reuses a stale
//! proxy opener, needs the stdlib `email` package in a frozen build, and
//! did its own redirect and JSON handling. This module replaces that
//! network path with WinInet (the same Windows stack browsers use, so it
//! follows the current user proxy/PAC/WPAD settings and the Windows
//! certificate store), and keeps the pure version/release logic in Rust.
//! The Python updater remains the fallback when the core DLL is missing,
//! disabled, or lacks these exports.

use crate::{input_bytes, json_escape, py_strip, write_out};
use std::time::{Duration, Instant};

const MAX_BODY_BYTES: usize = 2 * 1024 * 1024;
const MAX_JSON_DEPTH: usize = 96;

// ---------------------------------------------------------------------
// Small JSON parser (GitHub release metadata only; zero dependencies)
// ---------------------------------------------------------------------

#[derive(Clone, Debug)]
enum Json {
    Null,
    Bool(bool),
    Number,
    Str(String),
    Arr(Vec<Json>),
    Obj(Vec<(String, Json)>),
}

impl Json {
    fn get(&self, key: &str) -> Option<&Json> {
        match self {
            Json::Obj(items) => items
                .iter()
                .rev()
                .find(|(k, _)| k == key)
                .map(|(_, v)| v),
            _ => None,
        }
    }

    fn as_str(&self) -> Option<&str> {
        match self {
            Json::Str(s) => Some(s),
            _ => None,
        }
    }

    fn is_true(&self) -> bool {
        matches!(self, Json::Bool(true))
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len()
            && matches!(self.bytes[self.pos], b' ' | b'\n' | b'\r' | b'\t')
        {
            self.pos += 1;
        }
    }

    fn parse_value(&mut self) -> Result<Json, ()> {
        self.skip_ws();
        if self.pos >= self.bytes.len() {
            return Err(());
        }
        match self.bytes[self.pos] {
            b'n' => {
                self.consume_literal(b"null")?;
                Ok(Json::Null)
            }
            b't' => {
                self.consume_literal(b"true")?;
                Ok(Json::Bool(true))
            }
            b'f' => {
                self.consume_literal(b"false")?;
                Ok(Json::Bool(false))
            }
            b'"' => Ok(Json::Str(self.parse_string()?)),
            b'[' => self.parse_array(),
            b'{' => self.parse_object(),
            b'-' | b'0'..=b'9' => {
                self.parse_number()?;
                Ok(Json::Number)
            }
            _ => Err(()),
        }
    }

    fn consume_literal(&mut self, lit: &[u8]) -> Result<(), ()> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(())
        }
    }

    fn parse_string(&mut self) -> Result<String, ()> {
        if self.bytes.get(self.pos) != Some(&b'"') {
            return Err(());
        }
        self.pos += 1;
        let mut out = String::new();
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'"' {
                self.pos += 1;
                return Ok(out);
            }
            if b < 0x20 {
                return Err(());
            }
            if b == b'\\' {
                self.pos += 1;
                let esc = *self.bytes.get(self.pos).ok_or(())?;
                self.pos += 1;
                match esc {
                    b'"' => out.push('"'),
                    b'\\' => out.push('\\'),
                    b'/' => out.push('/'),
                    b'b' => out.push('\u{08}'),
                    b'f' => out.push('\u{0c}'),
                    b'n' => out.push('\n'),
                    b'r' => out.push('\r'),
                    b't' => out.push('\t'),
                    b'u' => {
                        let unit = self.parse_u16()?;
                        if (0xD800..=0xDBFF).contains(&unit) {
                            if self.bytes.get(self.pos..self.pos + 2) != Some(b"\\u") {
                                out.push('\u{fffd}');
                            } else {
                                self.pos += 2;
                                let low = self.parse_u16()?;
                                if (0xDC00..=0xDFFF).contains(&low) {
                                    let cp = 0x10000
                                        + (((unit as u32) - 0xD800) << 10)
                                        + ((low as u32) - 0xDC00);
                                    out.push(char::from_u32(cp).unwrap_or('\u{fffd}'));
                                } else {
                                    out.push('\u{fffd}');
                                    if let Some(ch) = char::from_u32(low as u32) {
                                        out.push(ch);
                                    }
                                }
                            }
                        } else if let Some(ch) = char::from_u32(unit as u32) {
                            out.push(ch);
                        } else {
                            out.push('\u{fffd}');
                        }
                    }
                    _ => return Err(()),
                }
                continue;
            }
            let start = self.pos;
            while self.pos < self.bytes.len()
                && self.bytes[self.pos] != b'"'
                && self.bytes[self.pos] != b'\\'
                && self.bytes[self.pos] >= 0x20
            {
                self.pos += 1;
            }
            let chunk = std::str::from_utf8(&self.bytes[start..self.pos]).map_err(|_| ())?;
            out.push_str(chunk);
        }
        Err(())
    }

    fn parse_u16(&mut self) -> Result<u16, ()> {
        let raw = self.bytes.get(self.pos..self.pos + 4).ok_or(())?;
        let mut value: u16 = 0;
        for &b in raw {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(()),
            };
            value = (value << 4) | digit;
        }
        self.pos += 4;
        Ok(value)
    }

    fn parse_number(&mut self) -> Result<(), ()> {
        let start = self.pos;
        if self.bytes.get(self.pos) == Some(&b'-') {
            self.pos += 1;
        }
        let digits_start = self.pos;
        while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
            self.pos += 1;
        }
        if self.pos == digits_start {
            return Err(());
        }
        if self.bytes.get(self.pos) == Some(&b'.') {
            self.pos += 1;
            let frac_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == frac_start {
                return Err(());
            }
        }
        if matches!(self.bytes.get(self.pos), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.bytes.get(self.pos), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exp_start = self.pos;
            while self.pos < self.bytes.len() && self.bytes[self.pos].is_ascii_digit() {
                self.pos += 1;
            }
            if self.pos == exp_start {
                return Err(());
            }
        }
        if self.pos == start {
            return Err(());
        }
        Ok(())
    }

    fn parse_array(&mut self) -> Result<Json, ()> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(());
        }
        self.depth += 1;
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b']') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Arr(items));
        }
        loop {
            let value = self.parse_value()?;
            items.push(value);
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Arr(items));
                }
                _ => return Err(()),
            }
        }
    }

    fn parse_object(&mut self) -> Result<Json, ()> {
        if self.depth >= MAX_JSON_DEPTH {
            return Err(());
        }
        self.depth += 1;
        self.pos += 1; // '{'
        let mut items = Vec::new();
        self.skip_ws();
        if self.bytes.get(self.pos) == Some(&b'}') {
            self.pos += 1;
            self.depth -= 1;
            return Ok(Json::Obj(items));
        }
        loop {
            self.skip_ws();
            let key = self.parse_string()?;
            self.skip_ws();
            if self.bytes.get(self.pos) != Some(&b':') {
                return Err(());
            }
            self.pos += 1;
            let value = self.parse_value()?;
            items.push((key, value));
            self.skip_ws();
            match self.bytes.get(self.pos) {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(Json::Obj(items));
                }
                _ => return Err(()),
            }
        }
    }
}

fn parse_json(text: &str) -> Result<Json, ()> {
    let bytes = text.as_bytes();
    let mut parser = Parser {
        bytes,
        pos: 0,
        depth: 0,
    };
    let value = parser.parse_value()?;
    parser.skip_ws();
    if parser.pos != bytes.len() {
        return Err(());
    }
    Ok(value)
}

// ---------------------------------------------------------------------
// Version rules (identical to hookip/app.py _ver_tuple/_trim_zeros/
// _update_rule; the Python path remains the reference fallback)
// ---------------------------------------------------------------------

pub fn ver_tuple(text: &str) -> Vec<u64> {
    let stripped = py_strip(text);
    let stripped = stripped.trim_start_matches(|c| c == 'v' || c == 'V');
    let core = stripped.split('+').next().unwrap_or(stripped);
    let core = core.split('-').next().unwrap_or(core);
    let mut parts: Vec<u64> = Vec::new();
    for segment in core.split('.').take(4) {
        let piece = py_strip(segment);
        // Every component must be digits: `v9.9.9evil` is unparseable, not
        // a silent (9, 9, 0) release.
        if piece.is_empty() || !piece.bytes().all(|b| b.is_ascii_digit()) {
            return vec![0];
        }
        match piece.parse::<u64>() {
            Ok(value) => parts.push(value),
            Err(_) => return vec![0],
        }
    }
    if parts.is_empty() {
        return vec![0];
    }
    while parts.len() < 3 {
        parts.push(0);
    }
    parts
}

fn trim_zeros(ver: &[u64]) -> Vec<u64> {
    let mut out = if ver.is_empty() {
        vec![0]
    } else {
        ver.to_vec()
    };
    while out.len() > 1 && out.last() == Some(&0) {
        out.pop();
    }
    out
}

fn update_rule_impl(
    latest: &str,
    local: &str,
    prerelease: bool,
    manual: bool,
    test_build: bool,
) -> &'static str {
    if latest.is_empty() {
        return "none";
    }
    let remote = ver_tuple(latest);
    if remote == vec![0] {
        return "none";
    }
    let local_ver = ver_tuple(local);
    if trim_zeros(&remote) == trim_zeros(&local_ver) {
        return "current";
    }
    if remote < local_ver {
        return "ahead";
    }
    if prerelease && !manual {
        return "prerelease";
    }
    if test_build {
        return "test";
    }
    "update"
}

fn tag_is_newer(tag: &str, local: &str, test_build: bool) -> bool {
    matches!(
        update_rule_impl(tag, local, tag.contains('-'), false, test_build),
        "update" | "test" | "prerelease"
    )
}

// ---------------------------------------------------------------------
// URL trust and release metadata parsing
// ---------------------------------------------------------------------

fn url_host_https(url: &str) -> Option<String> {
    let text = url.trim();
    let scheme_end = text.find("://")?;
    if !text[..scheme_end].eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = &text[scheme_end + 3..];
    let authority_end = rest
        .find(|c| matches!(c, '/' | '?' | '#'))
        .unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    if authority.is_empty()
        || authority.contains('@')
        || authority.contains('\\')
        || authority.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    let mut host = authority;
    if authority.starts_with('[') {
        let close = authority.find(']')?;
        host = &authority[..=close];
        let tail = &authority[close + 1..];
        if !tail.is_empty() {
            let port = tail.strip_prefix(':')?;
            if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
        }
        return Some(host.to_ascii_lowercase());
    }
    if let Some(colon) = authority.rfind(':') {
        if authority[..colon].contains(':') {
            return None;
        }
        let port = &authority[colon + 1..];
        if port.is_empty() || !port.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        host = &authority[..colon];
    }
    let lower = host.to_ascii_lowercase();
    if lower.is_empty() || lower.starts_with('.') || lower.ends_with('.') {
        return None;
    }
    if lower
        .chars()
        .any(|c| !(c.is_ascii_alphanumeric() || c == '-' || c == '.'))
    {
        return None;
    }
    Some(lower)
}

fn host_trusted(host: &str) -> bool {
    let h = host.to_ascii_lowercase();
    for suffix in ["github.com", "githubusercontent.com"] {
        if h == suffix || h.ends_with(&format!(".{suffix}")) {
            return true;
        }
    }
    false
}

fn trusted_update_url(url: &str) -> bool {
    url_host_https(url).map(|h| host_trusted(&h)).unwrap_or(false)
}

fn url_allowed(url: &str, allow_host: &str) -> bool {
    let Some(host) = url_host_https(url) else {
        return false;
    };
    if host_trusted(&host) {
        return true;
    }
    !allow_host.is_empty() && host == allow_host.to_ascii_lowercase()
}

fn dl_stem(url: &str) -> String {
    let trimmed = url.trim_end_matches('/');
    let no_query = trimmed.split('?').next().unwrap_or(trimmed);
    let base = no_query.rsplit('/').next().unwrap_or(no_query).to_lowercase();
    if let Some(stem) = base.strip_suffix(".sha256") {
        stem.to_string()
    } else {
        base
    }
}

#[derive(Clone, Debug, Default)]
struct PickPair {
    asset: Option<String>,
    sha_asset: Option<String>,
}

#[derive(Clone, Debug, Default)]
struct ReleaseInfo {
    latest: String,
    url: String,
    prerelease: bool,
    body: Option<String>,
    asset: Option<String>,
    sha_asset: Option<String>,
}

fn json_is_true(value: Option<&Json>) -> bool {
    value.map(Json::is_true).unwrap_or(false)
}

fn percent_encode_tag(tag: &str) -> String {
    let mut out = String::new();
    for &b in tag.as_bytes() {
        if b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.' | b'_' | b'~') {
            out.push(b as char);
        } else {
            out.push_str(&format!("%{b:02X}"));
        }
    }
    out
}

fn with_sha_suffix(url: &str) -> String {
    let cut = url.find(['?', '#']).unwrap_or(url.len());
    let (base, tail) = url.split_at(cut);
    format!("{base}.sha256{tail}")
}

fn release_from_json(
    text: &str,
    arch: &str,
    repo: &str,
) -> Result<ReleaseInfo, ()> {
    let root = parse_json(text)?;
    let empty = Json::Obj(Vec::new());
    let data: &Json = match &root {
        Json::Arr(rows) => {
            // Manual checks list releases in creation order. Pick the
            // highest version among non-draft rows (pre-releases included)
            // instead of blindly taking the first row, which may be an
            // older pre-release created after a newer stable release.
            let mut best: Option<(&Json, Vec<u64>)> = None;
            for row in rows {
                if !matches!(row, Json::Obj(_))
                    || json_is_true(row.get("draft"))
                {
                    continue;
                }
                let tag = row
                    .get("tag_name")
                    .and_then(Json::as_str)
                    .unwrap_or("")
                    .trim();
                let key = ver_tuple(tag);
                if best.as_ref().map(|(_, k)| key > *k).unwrap_or(true) {
                    best = Some((row, key));
                }
            }
            best.map(|(row, _)| row).unwrap_or(&empty)
        }
        _ => &root,
    };
    if !matches!(data, Json::Obj(_)) {
        return Err(());
    }
    let latest = data
        .get("tag_name")
        .and_then(Json::as_str)
        .unwrap_or("")
        .trim()
        .to_string();
    let default_url = format!("https://github.com/{repo}/releases");
    let mut page_url = data
        .get("html_url")
        .and_then(Json::as_str)
        .unwrap_or("")
        .to_string();
    if page_url.is_empty() {
        page_url = default_url.clone();
    }
    if !trusted_update_url(&page_url) {
        page_url = default_url;
    }
    let prerelease = json_is_true(data.get("prerelease"));
    let body = data
        .get("body")
        .and_then(Json::as_str)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let assets: &[Json] = match data.get("assets") {
        Some(Json::Arr(items)) => items,
        _ => &[],
    };
    let want = if arch.to_ascii_lowercase().contains("arm") {
        "arm64"
    } else {
        "x64"
    };
    let mut shas: Vec<(String, String)> = Vec::new();
    let mut cands: Vec<(String, String)> = Vec::new();
    for item in assets {
        if !matches!(item, Json::Obj(_)) {
            continue;
        }
        let name = item.get("name").and_then(Json::as_str).unwrap_or("");
        let lower = name.to_ascii_lowercase();
        let url = match item.get("browser_download_url").and_then(Json::as_str) {
            Some(u) if trusted_update_url(u) => u.to_string(),
            _ => continue,
        };
        if lower.ends_with(".sha256") {
            shas.push((lower, url));
            continue;
        }
        if !lower.ends_with(".exe") || lower.contains("test") {
            continue;
        }
        if lower.contains("arm64") && want != "arm64" {
            continue;
        }
        if (lower.contains("x64")
            || lower.contains("amd64")
            || lower.contains("x86_64"))
            && want != "x64"
        {
            continue;
        }
        cands.push((lower, url));
    }
    cands.sort_by_key(|(name, _)| {
        if name.contains(want) {
            0
        } else if name == "hookip.exe" {
            1
        } else {
            2
        }
    });
    let pair = if cands.is_empty() {
        PickPair {
            asset: None,
            sha_asset: shas.first().map(|(_, u)| u.clone()),
        }
    } else if shas.is_empty() {
        PickPair {
            asset: Some(cands[0].1.clone()),
            sha_asset: None,
        }
    } else {
        let mut found: Option<PickPair> = None;
        for (_, url) in &cands {
            for (_, surl) in &shas {
                if dl_stem(url) == dl_stem(surl) {
                    found = Some(PickPair {
                        asset: Some(url.clone()),
                        sha_asset: Some(surl.clone()),
                    });
                    break;
                }
            }
            if found.is_some() {
                break;
            }
        }
        found.unwrap_or_else(|| PickPair {
            asset: None,
            sha_asset: shas.first().map(|(_, u)| u.clone()),
        })
    };
    let asset = pair.asset;
    let mut sha_asset = pair.sha_asset;
    if asset.is_some() && sha_asset.is_none() {
        if let Some(ref a) = asset {
            sha_asset = Some(with_sha_suffix(a));
        }
    }
    Ok(ReleaseInfo {
        latest,
        url: page_url,
        prerelease,
        body,
        asset,
        sha_asset,
    })
}

fn mirror_latest_tag(text: &str) -> Option<String> {
    let root = parse_json(text).ok()?;
    let rows: Vec<&Json> = match &root {
        Json::Arr(items) => items.iter().take(30).collect(),
        Json::Obj(_) => vec![&root],
        _ => return None,
    };
    for row in rows {
        if !matches!(row, Json::Obj(_)) {
            continue;
        }
        if json_is_true(row.get("draft"))
            || json_is_true(row.get("prerelease"))
        {
            continue;
        }
        let tag = row
            .get("tag_name")
            .and_then(Json::as_str)
            .unwrap_or("")
            .trim();
        if tag.is_empty() || tag.contains('/') || tag.contains(' ') {
            continue;
        }
        if ver_tuple(tag) == vec![0] {
            continue;
        }
        return Some(tag.to_string());
    }
    None
}

fn tag_from_redirect_url(final_url: &str) -> Option<String> {
    let marker = "/tag/";
    let idx = final_url.rfind(marker)?;
    let tag = &final_url[idx + marker.len()..];
    let tag = tag
        .split(['?', '#'])
        .next()
        .unwrap_or(tag)
        .trim_end_matches('/')
        .trim();
    if tag.is_empty()
        || tag == "latest"
        || tag.contains('/')
        || tag.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return None;
    }
    Some(tag.to_string())
}

// ---------------------------------------------------------------------
// Release JSON output (for the Python bridge and offline parity tests)
// ---------------------------------------------------------------------

fn push_opt_string(out: &mut String, value: &Option<String>) {
    match value {
        Some(s) => json_escape(s, out),
        None => out.push_str("null"),
    }
}

fn release_json(info: &ReleaseInfo) -> String {
    let mut out = String::from("{\"ok\":true,\"latest\":");
    json_escape(&info.latest, &mut out);
    out.push_str(",\"url\":");
    json_escape(&info.url, &mut out);
    out.push_str(",\"prerelease\":");
    out.push_str(if info.prerelease { "true" } else { "false" });
    out.push_str(",\"body\":");
    push_opt_string(&mut out, &info.body);
    out.push_str(",\"asset\":");
    push_opt_string(&mut out, &info.asset);
    out.push_str(",\"sha_asset\":");
    push_opt_string(&mut out, &info.sha_asset);
    out.push('}');
    out
}

fn normalize_url_path(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest = &url[scheme_end + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = &url[..scheme_end + 3 + auth_end];
    let suffix = &rest[auth_end..];
    let (path, tail) = match suffix.find(['?', '#']) {
        Some(i) => (&suffix[..i], &suffix[i..]),
        None => (suffix, ""),
    };
    let mut stack: Vec<&str> = Vec::new();
    for seg in path.split('/') {
        if seg.is_empty() || seg == "." {
            continue;
        }
        if seg == ".." {
            stack.pop();
        } else {
            stack.push(seg);
        }
    }
    let mut out = String::from(origin);
    out.push('/');
    out.push_str(&stack.join("/"));
    out.push_str(tail);
    out
}

fn resolve_redirect_url(base: &str, location: &str) -> Option<String> {
    let loc = location.trim();
    if loc.is_empty()
        || loc.chars().any(|c| c.is_control() || c.is_whitespace())
    {
        return None;
    }
    if loc.as_bytes().len() >= 8
        && loc.as_bytes()[..8].eq_ignore_ascii_case(b"https://")
    {
        return Some(loc.to_string());
    }
    // Any other explicit scheme (http:, ftp:, file:, javascript:, ...) is
    // refused; relative targets inherit https from the trusted base below.
    if loc.contains("://") || loc.contains('\\') {
        return None;
    }
    // Reject any explicit scheme even without slashes (javascript:, data:).
    let first_segment = loc.split(['/', '?', '#']).next().unwrap_or(loc);
    if first_segment.contains(':') {
        return None;
    }
    if loc.starts_with("//") {
        let base = base.trim();
        let scheme_end = base.find("://")?;
        if !base[..scheme_end].eq_ignore_ascii_case("https") {
            return None;
        }
        return Some(format!("https:{loc}"));
    }
    let scheme_end = base.find("://")?;
    if !base[..scheme_end].eq_ignore_ascii_case("https") {
        return None;
    }
    let rest = &base[scheme_end + 3..];
    let auth_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let origin = &base[..scheme_end + 3 + auth_end];
    if loc.starts_with('/') {
        return Some(normalize_url_path(&format!("{origin}{loc}")));
    }
    let path_and_more = &rest[auth_end..];
    let path_only = path_and_more
        .split(['?', '#'])
        .next()
        .unwrap_or(path_and_more);
    if path_only.is_empty() && !path_and_more.starts_with('/') {
        return Some(normalize_url_path(&format!("{origin}/{loc}")));
    }
    if loc.starts_with('?') {
        return Some(format!("{origin}{path_only}{loc}"));
    }
    let dir = match path_only.rfind('/') {
        Some(i) => &path_only[..=i],
        None => "/",
    };
    Some(normalize_url_path(&format!("{origin}{dir}{loc}")))
}

// ---------------------------------------------------------------------
// WinInet HTTP fetcher
// ---------------------------------------------------------------------

#[cfg(windows)]
mod wininet {
    use super::*;
    use std::ffi::c_void;

    type Hinternet = *mut c_void;

    const ACCESS_PRECONFIG: u32 = 0;
    const ACCESS_DIRECT: u32 = 1;
    const OPT_CONNECT_TIMEOUT: u32 = 2;
    const OPT_SEND_TIMEOUT: u32 = 5;
    const OPT_RECEIVE_TIMEOUT: u32 = 6;
    const OPT_REFRESH: u32 = 37;
    const OPT_SETTINGS_CHANGED: u32 = 39;
    const FLAG_RELOAD: u32 = 0x8000_0000;
    const FLAG_NO_CACHE_WRITE: u32 = 0x0400_0000;
    const FLAG_NO_UI: u32 = 0x0000_0200;
    const FLAG_NO_AUTO_REDIRECT: u32 = 0x0020_0000;
    const HTTP_QUERY_STATUS_CODE: u32 = 19;
    const HTTP_QUERY_LOCATION: u32 = 33;
    const HTTP_QUERY_FLAG_NUMBER: u32 = 0x2000_0000;

    #[link(name = "wininet")]
    extern "system" {
        fn InternetOpenW(
            lpsz_agent: *const u16,
            dw_access_type: u32,
            lpsz_proxy: *const u16,
            lpsz_proxy_bypass: *const u16,
            dw_flags: u32,
        ) -> Hinternet;
        fn InternetOpenUrlW(
            h_internet: Hinternet,
            lpsz_url: *const u16,
            lpsz_headers: *const u16,
            dw_headers_length: u32,
            dw_flags: u32,
            dw_context: usize,
        ) -> Hinternet;
        fn InternetReadFile(
            h_file: Hinternet,
            lp_buffer: *mut u8,
            dw_number_of_bytes_to_read: u32,
            lpdw_number_of_bytes_read: *mut u32,
        ) -> i32;
        fn HttpQueryInfoW(
            h_request: Hinternet,
            dw_info_level: u32,
            lp_buffer: *mut c_void,
            lpdw_buffer_length: *mut u32,
            lpdw_index: *mut u32,
        ) -> i32;
        fn InternetSetOptionW(
            h_internet: Hinternet,
            dw_option: u32,
            lp_buffer: *mut c_void,
            dw_buffer_length: u32,
        ) -> i32;
        fn InternetCloseHandle(h_internet: Hinternet) -> i32;
    }

    struct Handle(Hinternet);
    impl Drop for Handle {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe {
                    InternetCloseHandle(self.0);
                }
            }
        }
    }

    fn wide(text: &str) -> Vec<u16> {
        text.encode_utf16().chain(std::iter::once(0)).collect()
    }

    fn last_error_code() -> u32 {
        std::io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(0) as u32
    }

    fn is_cert_error(code: u32) -> bool {
        matches!(
            code,
            12037 | 12038 | 12045 | 12055 | 12056 | 12057 | 12062 | 12070 | 12169 | 12170
        )
    }

    fn cert_description(code: u32) -> &'static str {
        match code {
            12037 => "certificate date invalid",
            12038 => "certificate common name mismatch",
            12045 => "invalid certificate authority",
            12055 => "certificate errors",
            12056 => "certificate revocation unknown",
            12057 => "certificate revocation failed",
            12062 => "certificate weak signature",
            12070 => "certificate common name invalid",
            12169 => "invalid certificate",
            12170 => "certificate revoked",
            _ => "certificate verification failed",
        }
    }

    fn error_description(code: u32) -> &'static str {
        match code {
            12001 => "out of handles",
            12002 => "request timed out",
            12007 => "name not resolved",
            12029 => "cannot connect",
            12030 => "connection aborted",
            12031 => "connection reset",
            12041 => "https to http redirect refused",
            12057 => "certificate revocation failed",
            12150 => "HTTP header not found",
            12152 => "invalid server response",
            12156 => "redirect failed",
            12157 => "SSL handshake failed",
            12163 => "server unreachable",
            12164 => "proxy server unreachable",
            12167 => "automatic proxy script could not be downloaded",
            12169 => "invalid certificate",
            12170 => "certificate revoked",
            12183 => "HTTP protocol mismatch",
            _ => "WinInet request failed",
        }
    }

    fn set_timeout(session: Hinternet, option: u32, ms: u32) {
        let value = ms.max(1);
        unsafe {
            InternetSetOptionW(
                session,
                option,
                &value as *const u32 as *mut c_void,
                std::mem::size_of::<u32>() as u32,
            );
        }
    }

    fn refresh_proxy_settings() {
        // WinInet caches proxy/PAC state per process. HookIP changes the
        // user proxy after launch (Start/Stop), so tell the stack to reload
        // it before a PRECONFIG request instead of reusing a stale route.
        unsafe {
            InternetSetOptionW(
                std::ptr::null_mut(),
                OPT_SETTINGS_CHANGED,
                std::ptr::null_mut(),
                0,
            );
            InternetSetOptionW(
                std::ptr::null_mut(),
                OPT_REFRESH,
                std::ptr::null_mut(),
                0,
            );
        }
    }

    fn error_from_code(code: u32) -> FetchError {
        if is_cert_error(code) {
            FetchError::Tls(format!(
                "{} (WinINet {})",
                cert_description(code),
                code
            ))
        } else {
            FetchError::Transport {
                code,
                message: format!(
                    "{} (WinINet {})",
                    error_description(code),
                    code
                ),
            }
        }
    }

    fn query_location(request: Hinternet) -> Result<String, FetchError> {
        let mut buf = vec![0u16; 4096];
        let mut bytes = (buf.len() * 2) as u32;
        let ok = unsafe {
            HttpQueryInfoW(
                request,
                HTTP_QUERY_LOCATION,
                buf.as_mut_ptr() as *mut c_void,
                &mut bytes,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            let code = last_error_code();
            if code == 12055 || is_cert_error(code) {
                return Err(error_from_code(code));
            }
            return Err(FetchError::Transport {
                code,
                message: "redirect response carried no Location header".to_string(),
            });
        }
        let n = ((bytes as usize) / 2).min(buf.len());
        let mut slice = &buf[..n];
        while slice.last() == Some(&0) {
            slice = &slice[..slice.len() - 1];
        }
        let value = String::from_utf16_lossy(slice);
        if value.is_empty() || value.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err(FetchError::Transport {
                code: 0,
                message: "redirect response carried an invalid Location header".to_string(),
            });
        }
        Ok(value)
    }

    pub(super) enum RawResponse {
        HttpResponse {
            status: u32,
            final_url: String,
            body: Vec<u8>,
        },
    }

    pub(super) fn fetch_once(
        use_proxy: bool,
        url: &str,
        headers: &str,
        timeout_ms: u32,
        allow_host: &str,
    ) -> Result<RawResponse, FetchError> {
        if url.is_empty()
            || headers.contains('\0')
            || url.chars().any(|c| c.is_control() || c.is_whitespace())
        {
            return Err(FetchError::Transport {
                code: 0,
                message: "invalid update URL or headers".to_string(),
            });
        }
        if !url_allowed(url, allow_host) {
            return Err(FetchError::Transport {
                code: 0,
                message: format!(
                    "update check: refused an untrusted address ({url})"
                ),
            });
        }
        if use_proxy {
            refresh_proxy_settings();
        }
        let agent = wide("HookIP-updater");
        let access = if use_proxy {
            ACCESS_PRECONFIG
        } else {
            ACCESS_DIRECT
        };
        let session_raw = unsafe {
            InternetOpenW(
                agent.as_ptr(),
                access,
                std::ptr::null(),
                std::ptr::null(),
                0,
            )
        };
        if session_raw.is_null() {
            let code = last_error_code();
            return Err(error_from_code(code));
        }
        let session = Handle(session_raw);
        // Split the per-request budget between connect and I/O so one
        // blocking WinInet call cannot consume several times the timeout.
        let connect_ms = timeout_ms.max(1).min(5_000);
        let io_ms = timeout_ms.saturating_sub(connect_ms).max(500);
        set_timeout(session.0, OPT_CONNECT_TIMEOUT, connect_ms);
        set_timeout(session.0, OPT_SEND_TIMEOUT, io_ms);
        set_timeout(session.0, OPT_RECEIVE_TIMEOUT, io_ms);

        let headers_w = wide(headers);
        // Automatic WinInet redirects can cross hosts or downgrade https;
        // follow them manually, validating every hop against the same
        // host/HTTPS trust rule before the request is sent.
        let flags = FLAG_RELOAD
            | FLAG_NO_CACHE_WRITE
            | FLAG_NO_UI
            | FLAG_NO_AUTO_REDIRECT;
        let request_deadline =
            std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms.max(1) as u64);
        let mut current_url = url.to_string();
        for hop in 0..=4usize {
            if std::time::Instant::now() >= request_deadline {
                return Err(FetchError::Transport {
                    code: 0,
                    message: "update check timed out (request deadline exceeded)".to_string(),
                });
            }
            let url_w = wide(&current_url);
            let req_raw = unsafe {
                InternetOpenUrlW(
                    session.0,
                    url_w.as_ptr(),
                    headers_w.as_ptr(),
                    u32::MAX,
                    flags,
                    0,
                )
            };
            if req_raw.is_null() {
                return Err(error_from_code(last_error_code()));
            }
            let request = Handle(req_raw);

            let mut status: u32 = 0;
            let mut status_len = std::mem::size_of::<u32>() as u32;
            let got_status = unsafe {
                HttpQueryInfoW(
                    request.0,
                    HTTP_QUERY_STATUS_CODE | HTTP_QUERY_FLAG_NUMBER,
                    &mut status as *mut u32 as *mut c_void,
                    &mut status_len,
                    std::ptr::null_mut(),
                )
            };
            if got_status == 0 {
                let code = last_error_code();
                if code == 12055 || is_cert_error(code) {
                    return Err(error_from_code(code));
                }
                return Err(FetchError::Transport {
                    code,
                    message: format!(
                        "{} (WinINet {})",
                        error_description(code),
                        code
                    ),
                });
            }

            if matches!(status, 301 | 302 | 303 | 307 | 308) {
                if hop == 4 {
                    return Err(FetchError::Transport {
                        code: 0,
                        message: "update check: too many redirects (limit 4)".to_string(),
                    });
                }
                let location = query_location(request.0)?;
                drop(request);
                let next = resolve_redirect_url(&current_url, &location)
                    .ok_or_else(|| FetchError::Transport {
                        code: 0,
                        message: "update check: invalid redirect target — refused".to_string(),
                    })?;
                if !url_allowed(&next, allow_host) {
                    return Err(FetchError::Transport {
                        code: 0,
                        message: format!(
                            "update check: redirected to an untrusted address ({next}) — refused"
                        ),
                    });
                }
                current_url = next;
                continue;
            }

            if status >= 400 {
                return Ok(RawResponse::HttpResponse {
                    status,
                    final_url: current_url,
                    body: Vec::new(),
                });
            }

            let mut body = Vec::new();
            let mut chunk = [0u8; 8192];
            let mut truncated = false;
            loop {
                if std::time::Instant::now() >= request_deadline {
                    return Err(FetchError::Transport {
                        code: 0,
                        message: "update check timed out (request deadline exceeded)".to_string(),
                    });
                }
                let mut read: u32 = 0;
                let ok = unsafe {
                    InternetReadFile(
                        request.0,
                        chunk.as_mut_ptr(),
                        chunk.len() as u32,
                        &mut read,
                    )
                };
                if ok == 0 {
                    let code = last_error_code();
                    if code == 0 {
                        break;
                    }
                    if code == 12055 || is_cert_error(code) {
                        return Err(error_from_code(code));
                    }
                    return Err(FetchError::Transport {
                        code,
                        message: format!(
                            "{} (WinINet {})",
                            error_description(code),
                            code
                        ),
                    });
                }
                if read == 0 {
                    break;
                }
                let take =
                    (read as usize).min(MAX_BODY_BYTES.saturating_sub(body.len()));
                body.extend_from_slice(&chunk[..take]);
                if body.len() >= MAX_BODY_BYTES || take < read as usize {
                    truncated = true;
                    break;
                }
            }
            if truncated {
                // A body beyond the cap cannot be a valid release list; the
                // caller treats it as malformed instead of buffering forever.
                body.clear();
            }
            return Ok(RawResponse::HttpResponse {
                status,
                final_url: current_url,
                body,
            });
        }
        Err(FetchError::Transport {
            code: 0,
            message: "update check: too many redirects (limit 4)".to_string(),
        })
    }
}

#[derive(Debug)]
enum FetchError {
    Tls(String),
    Transport { code: u32, message: String },
}

#[cfg(not(windows))]
mod wininet {
    use super::*;

    pub(super) enum RawResponse {
        HttpResponse {
            status: u32,
            final_url: String,
            body: Vec<u8>,
        },
    }

    pub(super) fn fetch_once(
        _use_proxy: bool,
        _url: &str,
        _headers: &str,
        _timeout_ms: u32,
        _allow_host: &str,
    ) -> Result<RawResponse, FetchError> {
        Err(FetchError::Transport {
            code: 0,
            message: "WinInet is unavailable on this platform".to_string(),
        })
    }
}

struct HttpResp {
    status: u32,
    final_url: String,
    body: Vec<u8>,
}

fn remaining_timeout(deadline: Instant, default_ms: u32, reserve: bool) -> Result<u32, FetchError> {
    // Python fetch(): remaining <= 0.5 s aborts; reserve halves a timeout
    // that is still >= 8 s so the fallback request has time to run.
    let remaining = deadline.saturating_duration_since(Instant::now());
    let rem_ms = remaining.as_millis().min(u32::MAX as u128) as u32;
    if remaining <= Duration::from_millis(500) {
        return Err(FetchError::Transport {
            code: 0,
            message: "update check timed out (update-check deadline exceeded)".to_string(),
        });
    }
    let t = default_ms.min(rem_ms);
    if reserve && t >= 8_000 {
        Ok(4_000.max(t.min(rem_ms / 2)))
    } else {
        Ok(t.max(1))
    }
}

fn fetch_with_policy(
    url: &str,
    headers: &str,
    allow_host: &str,
    default_ms: u32,
    reserve: bool,
    deadline: Instant,
) -> Result<HttpResp, FetchError> {
    let timeout1 = remaining_timeout(deadline, default_ms, reserve)?;
    let first = wininet::fetch_once(true, url, headers, timeout1, allow_host);
    match first {
        Ok(wininet::RawResponse::HttpResponse {
            status,
            final_url,
            body,
        }) => {
            if status < 400 {
                return Ok(HttpResp {
                    status,
                    final_url,
                    body,
                });
            }
            // 403/404/429 are answers on the GitHub API (rate limit / missing
            // repo): retrying direct would double the request count. On the
            // redirect/relay hosts the same status may be a broken local
            // proxy, so retry direct once there.
            let api_host = url_host_https(url)
                .map(|h| h == "api.github.com")
                .unwrap_or(false);
            if status == 404 || (api_host && matches!(status, 403 | 429)) {
                return Ok(HttpResp {
                    status,
                    final_url,
                    body,
                });
            }
            // 500/502/503/401/407 etc. may be a broken local proxy path:
            // retry direct once, like Python's fetch().
        }
        Err(FetchError::Tls(detail)) => return Err(FetchError::Tls(detail)),
        Err(FetchError::Transport { .. }) => {}
    }
    let timeout2 = remaining_timeout(deadline, default_ms, false)?;
    match wininet::fetch_once(false, url, headers, timeout2, allow_host)? {
        wininet::RawResponse::HttpResponse {
            status,
            final_url,
            body,
        } => Ok(HttpResp {
            status,
            final_url,
            body,
        }),
    }
}

fn cache_headers(api: bool) -> String {
    let mut headers = String::from("Cache-Control: no-cache, no-store\r\nPragma: no-cache\r\n");
    if api {
        headers.push_str("Accept: application/vnd.github+json\r\n");
    }
    headers
}

fn redirect_fallback(
    repo: &str,
    deadline: Instant,
) -> (Option<String>, Option<u32>) {
    let url = format!("https://github.com/{repo}/releases/latest");
    let headers = cache_headers(false);
    let Ok(resp) =
        fetch_with_policy(&url, &headers, "", 10_000, false, deadline)
    else {
        return (None, None);
    };
    let status = Some(resp.status);
    if resp.status >= 400 {
        return (None, status);
    }
    (tag_from_redirect_url(&resp.final_url), status)
}

fn mirror_fallback(repo: &str, deadline: Instant) -> Option<String> {
    let mirrors = [
        ("gh-proxy.com", "https://gh-proxy.com/https://api.github.com/repos/{repo}/releases"),
        (
            "hk.gh-proxy.com",
            "https://hk.gh-proxy.com/https://api.github.com/repos/{repo}/releases",
        ),
    ];
    let headers = cache_headers(true);
    for (host, template) in mirrors {
        let url = template.replace("{repo}", repo);
        let Ok(resp) = fetch_with_policy(&url, &headers, host, 8_000, false, deadline) else {
            continue;
        };
        if resp.status >= 400 {
            continue;
        }
        let Ok(text) = std::str::from_utf8(&resp.body) else {
            continue;
        };
        if let Some(tag) = mirror_latest_tag(text) {
            return Some(tag);
        }
    }
    None
}

fn any_fallback(
    repo: &str,
    deadline: Instant,
) -> (Option<String>, bool, Option<u32>) {
    let (tag, redirect_status) = redirect_fallback(repo, deadline);
    if let Some(tag) = tag {
        return (Some(tag), false, redirect_status);
    }
    if let Some(tag) = mirror_fallback(repo, deadline) {
        return (Some(tag), true, redirect_status);
    }
    (None, false, redirect_status)
}

fn is_valid_repo(repo: &str) -> bool {
    if repo.is_empty() || repo.len() > 200 {
        return false;
    }
    let mut parts = repo.split('/');
    let owner = parts.next().unwrap_or("");
    let name = parts.next().unwrap_or("");
    if parts.next().is_some() || owner.is_empty() || name.is_empty() {
        return false;
    }
    repo.chars().all(|c| {
        c.is_ascii_alphanumeric() || matches!(c, '/' | '-' | '_' | '.')
    }) && owner != "." && owner != ".." && name != "." && name != ".."
}

#[derive(Default)]
struct CheckOutcome {
    latest: Option<String>,
    url: Option<String>,
    offline: bool,
    asset: Option<String>,
    sha_asset: Option<String>,
    prerelease: bool,
    body: Option<String>,
    http_error: Option<u32>,
    tls_note: Option<String>,
    relay: bool,
    transport: Option<(u32, String)>,
    dns_failed: bool,
}

fn apply_fallback_tag(
    outcome: &mut CheckOutcome,
    tag: String,
    relay: bool,
    repo: &str,
    local_version: &str,
    test_build: bool,
) {
    let encoded = percent_encode_tag(&tag);
    let tag_url = format!("https://github.com/{repo}/releases/tag/{encoded}");
    outcome.latest = Some(tag.clone());
    outcome.url = Some(tag_url);
    outcome.offline = false;
    outcome.prerelease = tag.contains('-');
    outcome.relay = relay;
    if tag_is_newer(&tag, local_version, test_build) {
        let base = format!("https://github.com/{repo}/releases/download/{encoded}");
        outcome.asset = Some(format!("{base}/HookIP.exe"));
        outcome.sha_asset = Some(format!("{base}/HookIP.exe.sha256"));
    } else {
        outcome.asset = None;
        outcome.sha_asset = None;
    }
}

fn do_check(
    repo: &str,
    manual: bool,
    arch: &str,
    local_version: &str,
    test_build: bool,
    timeout_ms: u32,
) -> Result<String, ()> {
    if !is_valid_repo(repo) {
        return Err(());
    }
    let deadline = Instant::now() + Duration::from_millis(timeout_ms as u64);
    let api_url = if manual {
        format!("https://api.github.com/repos/{repo}/releases?per_page=10")
    } else {
        format!("https://api.github.com/repos/{repo}/releases/latest")
    };
    let headers = cache_headers(true);
    let primary = fetch_with_policy(&api_url, &headers, "", 10_000, true, deadline);
    let mut outcome = CheckOutcome::default();
    let mut malformed = false;

    match primary {
        Ok(resp) if resp.status < 400 => {
            let text = std::str::from_utf8(&resp.body).unwrap_or("");
            match release_from_json(text, arch, repo) {
                Ok(info) => {
                    outcome.latest = Some(info.latest);
                    outcome.url = Some(info.url);
                    outcome.offline = false;
                    outcome.asset = info.asset;
                    outcome.sha_asset = info.sha_asset;
                    outcome.prerelease = info.prerelease;
                    outcome.body = info.body;
                }
                Err(()) => malformed = true,
            }
        }
        Ok(resp) => {
            // HTTP answer with no release body: 403/429/5xx can also be a
            // transient network/proxy state, but the fallback still runs.
            let code = resp.status;
            outcome.http_error = Some(code);
            outcome.offline = matches!(code, 403 | 429 | 500 | 502 | 503);
        }
        Err(FetchError::Tls(detail)) => {
            outcome.tls_note = Some(detail);
            outcome.offline = true;
        }
        Err(FetchError::Transport { code, message }) => {
            outcome.dns_failed = code == 12007;
            outcome.transport = Some((code, message));
            outcome.offline = true;
        }
    }

    if malformed {
        outcome.http_error = Some(0);
        outcome.offline = true;
        outcome.dns_failed = false;
    }

    let mut redirect_status: Option<u32> = None;
    if outcome.latest.is_none() {
        let (tag, relay, redir_status) = any_fallback(repo, deadline);
        redirect_status = redir_status;
        match tag {
            Some(tag) => {
                apply_fallback_tag(
                    &mut outcome,
                    tag,
                    relay,
                    repo,
                    local_version,
                    test_build,
                );
            }
            None => {
                // Keep the offline verdict from the primary failure:
                // HTTP 404/401/407 are answers, not offline states.
            }
        }
    }
    // A 404 from the API alone does not prove a private repo: a public
    // repo with no releases also answers 404. Only keep 404 when the
    // github.com releases/latest redirect itself explicitly answered 404.
    if outcome.latest.is_none()
        && outcome.http_error == Some(404)
        && redirect_status != Some(404)
    {
        outcome.http_error = None;
    }
    if outcome.latest.is_none() {
        // No release info at all: latest/url stay null, offline is the
        // verdict the UI renders (HTTP, TLS, transport or malformed body).
        outcome.url = None;
    }
    let fallback_python =
        outcome.dns_failed && outcome.latest.is_none() && outcome.offline;
    let mut out = String::from("{\"ok\":true,\"latest\":");
    match &outcome.latest {
        Some(s) => json_escape(s, &mut out),
        None => out.push_str("null"),
    }
    out.push_str(",\"url\":");
    match &outcome.url {
        Some(s) => json_escape(s, &mut out),
        None => out.push_str("null"),
    }
    out.push_str(",\"offline\":");
    out.push_str(if outcome.offline { "true" } else { "false" });
    out.push_str(",\"asset\":");
    push_opt_string(&mut out, &outcome.asset);
    out.push_str(",\"sha_asset\":");
    push_opt_string(&mut out, &outcome.sha_asset);
    out.push_str(",\"prerelease\":");
    out.push_str(if outcome.prerelease { "true" } else { "false" });
    out.push_str(",\"body\":");
    push_opt_string(&mut out, &outcome.body);
    out.push_str(",\"http_error\":");
    match outcome.http_error {
        Some(code) => out.push_str(&code.to_string()),
        None => out.push_str("null"),
    }
    out.push_str(",\"tls_note\":");
    push_opt_string(&mut out, &outcome.tls_note);
    out.push_str(",\"relay\":");
    out.push_str(if outcome.relay { "true" } else { "false" });
    out.push_str(",\"transport_error\":");
    match &outcome.transport {
        Some((code, message)) => {
            out.push_str("{\"code\":");
            out.push_str(&code.to_string());
            out.push_str(",\"message\":");
            json_escape(message, &mut out);
            out.push('}');
        }
        None => out.push_str("null"),
    }
    out.push_str(",\"dns_failed\":");
    out.push_str(if outcome.dns_failed { "true" } else { "false" });
    out.push_str(",\"fallback_python\":");
    out.push_str(if fallback_python { "true" } else { "false" });
    out.push('}');
    Ok(out)
}

// ---------------------------------------------------------------------
// C ABI exports (buffer protocol from crate root)
// ---------------------------------------------------------------------

unsafe fn input_str<'a>(ptr: *const u8, len: usize) -> Option<&'a str> {
    std::str::from_utf8(input_bytes(ptr, len)?).ok()
}

fn json_u64_array(values: &[u64]) -> String {
    let mut out = String::from("[");
    for (i, value) in values.iter().enumerate() {
        if i > 0 {
            out.push(',');
        }
        out.push_str(&value.to_string());
    }
    out.push(']');
    out
}

/// JSON array of the numeric version tuple, e.g. `[1,2,3]`. Non-ASCII
/// input is refused so the Python wrapper uses its exact fallback.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_update_ver_tuple(
    text: *const u8,
    len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let Some(value) = input_str(text, len) else {
        return -1;
    };
    if !value.is_ascii() {
        return -1;
    }
    let rendered = json_u64_array(&ver_tuple(value));
    write_out(out, cap, rendered.as_bytes())
}

/// Update decision code: 0 none, 1 ahead, 2 current, 3 prerelease, 4 test,
/// 5 update; -1 for invalid/non-ASCII input (Python fallback).
#[no_mangle]
pub unsafe extern "C" fn hookip_core_update_rule(
    latest: *const u8,
    latest_len: usize,
    local: *const u8,
    local_len: usize,
    prerelease: i32,
    manual: i32,
    test_build: i32,
) -> i32 {
    let Some(latest_s) = input_str(latest, latest_len) else {
        return -1;
    };
    let Some(local_s) = input_str(local, local_len) else {
        return -1;
    };
    if !latest_s.is_ascii() || !local_s.is_ascii() {
        return -1;
    }
    match update_rule_impl(
        latest_s,
        local_s,
        prerelease != 0,
        manual != 0,
        test_build != 0,
    ) {
        "none" => 0,
        "ahead" => 1,
        "current" => 2,
        "prerelease" => 3,
        "test" => 4,
        _ => 5,
    }
}

/// Parse a GitHub release JSON object/array into a JSON result object.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_update_release(
    json: *const u8,
    json_len: usize,
    manual: i32,
    arch: *const u8,
    arch_len: usize,
    repo: *const u8,
    repo_len: usize,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let _manual = manual;
    let Some(arch_s) = input_str(arch, arch_len) else {
        return -1;
    };
    let Some(repo_s) = input_str(repo, repo_len) else {
        return -1;
    };
    if !is_valid_repo(repo_s) {
        return -1;
    }
    let raw = if json_len == 0 {
        Some(&[][..])
    } else {
        if json.is_null() {
            return -1;
        }
        Some(std::slice::from_raw_parts(json, json_len))
    };
    let Some(bytes) = raw else {
        return -1;
    };
    let rendered = match std::str::from_utf8(bytes) {
        Ok(text) => match release_from_json(text, arch_s, repo_s) {
            Ok(info) => release_json(&info),
            Err(()) => "{\"ok\":false,\"why\":\"bad_json\"}".to_string(),
        },
        Err(_) => "{\"ok\":false,\"why\":\"bad_json\"}".to_string(),
    };
    write_out(out, cap, rendered.as_bytes())
}

/// Full update check: WinInet HTTPS (system proxy then direct), fallbacks
/// to github.com's redirect and the version-only public relays, and the
/// same release/asset rules as the Python worker.
#[no_mangle]
pub unsafe extern "C" fn hookip_core_update_check(
    repo: *const u8,
    repo_len: usize,
    manual: i32,
    arch: *const u8,
    arch_len: usize,
    local_version: *const u8,
    local_len: usize,
    test_build: i32,
    timeout_ms: i32,
    out: *mut u8,
    cap: usize,
) -> i32 {
    let Some(repo_s) = input_str(repo, repo_len) else {
        return -1;
    };
    let Some(arch_s) = input_str(arch, arch_len) else {
        return -1;
    };
    let Some(local_s) = input_str(local_version, local_len) else {
        return -1;
    };
    if timeout_ms <= 0 {
        return -1;
    }
    // Keep the native wait bounded even if a caller passes a huge value.
    let timeout = (timeout_ms as u32).min(60_000);
    let rendered = match do_check(
        repo_s,
        manual != 0,
        arch_s,
        local_s,
        test_build != 0,
        timeout,
    ) {
        Ok(text) => text,
        Err(()) => return -1,
    };
    write_out(out, cap, rendered.as_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn version_tuple_matches_python_shapes() {
        assert_eq!(ver_tuple("v1.2.3"), vec![1, 2, 3]);
        assert_eq!(ver_tuple("V2.0"), vec![2, 0, 0]);
        assert_eq!(ver_tuple("v1.2.20.150"), vec![1, 2, 20, 150]);
        assert_eq!(ver_tuple("1.2.0-beta.3+build.7"), vec![1, 2, 0]);
        assert_eq!(ver_tuple("garbage"), vec![0]);
        assert_eq!(ver_tuple(""), vec![0]);
        assert_eq!(ver_tuple(" v1.3 "), vec![1, 3, 0]);
        assert_eq!(ver_tuple("v9.9.9evil"), vec![0]);
        assert_eq!(ver_tuple("v1.x"), vec![0]);
        assert_eq!(ver_tuple("1..2"), vec![0]);
    }

    #[test]
    fn redirect_resolution_stays_on_trusted_https_hosts() {
        assert_eq!(
            resolve_redirect_url(
                "https://github.com/o/r/releases/latest",
                "https://github.com/o/r/releases/tag/v2"
            )
            .as_deref(),
            Some("https://github.com/o/r/releases/tag/v2")
        );
        assert_eq!(
            resolve_redirect_url(
                "https://github.com/o/r/releases/latest",
                "/o/r/releases/tag/v2"
            )
            .as_deref(),
            Some("https://github.com/o/r/releases/tag/v2")
        );
        assert_eq!(
            resolve_redirect_url(
                "https://github.com/o/r/releases/latest",
                "../tag/v1"
            )
            .as_deref(),
            Some("https://github.com/o/r/tag/v1")
        );
        assert!(resolve_redirect_url("https://github.com/x", "http://github.com/x").is_none());
        assert!(resolve_redirect_url("https://github.com/x", "javascript:alert(1)").is_none());
        assert!(resolve_redirect_url("https://github.com/x", "data:text/html,x").is_none());
        let proto = resolve_redirect_url("https://github.com/x", "//evil.com/x").unwrap();
        assert_eq!(proto, "https://evil.com/x");
        assert!(!url_allowed(&proto, ""));
        let next = resolve_redirect_url("https://github.com/x", "https://evil.com/x").unwrap();
        assert!(!url_allowed(&next, ""));
    }

    #[test]
    fn release_helpers_cover_manual_integer_and_suffix_cases() {
        assert_eq!(
            percent_encode_tag("v1.0+build/1?x"),
            "v1.0%2Bbuild%2F1%3Fx"
        );
        assert_eq!(
            with_sha_suffix("https://github.com/x/HookIP.exe?d=1"),
            "https://github.com/x/HookIP.exe.sha256?d=1"
        );
        let manual = concat!(
            "[{\"draft\":false,\"prerelease\":true,\"tag_name\":\"v1.0.0-beta\"},",
            "{\"draft\":false,\"prerelease\":false,\"tag_name\":\"v2.0.0\"}]"
        );
        let info = release_from_json(manual, "AMD64", "o/r").unwrap();
        assert_eq!(info.latest, "v2.0.0");
        let strict = r#"{"tag_name":123,"prerelease":"false","body":7,"assets":null}"#;
        let info2 = release_from_json(strict, "AMD64", "o/r").unwrap();
        assert_eq!(info2.latest, "");
        assert!(!info2.prerelease);
        assert!(info2.body.is_none());
        assert!(info2.asset.is_none());
        let mut rows = String::from("[");
        for i in 0..6 {
            if i > 0 {
                rows.push(',');
            }
            rows.push_str(&format!(
                "{{\"draft\":false,\"prerelease\":true,\"tag_name\":\"v9.{i}.0-beta\"}}"
            ));
        }
        rows.push_str(",{\"draft\":false,\"prerelease\":false,\"tag_name\":\"v8.0.0\"}]");
        assert_eq!(mirror_latest_tag(&rows).as_deref(), Some("v8.0.0"));
        assert!(parse_json("\u{feff}{\"tag_name\":\"v1\"}").is_err());
    }

    #[test]
    fn rule_matches_expected_decisions() {
        assert_eq!(update_rule_impl("", "1.3.3", false, false, false), "none");
        assert_eq!(
            update_rule_impl("v1.3.3.0", "1.3.3", false, false, false),
            "current"
        );
        assert_eq!(
            update_rule_impl("v0.9.0", "1.3.3", false, false, false),
            "ahead"
        );
        assert_eq!(
            update_rule_impl("v9.0.0-beta", "1.3.3", true, false, false),
            "prerelease"
        );
        assert_eq!(
            update_rule_impl("v9.0.0-beta", "1.3.3", true, true, false),
            "update"
        );
        assert_eq!(
            update_rule_impl("v9.0.0", "1.3.3", false, false, true),
            "test"
        );
        assert_eq!(
            update_rule_impl("nightly", "1.3.3", false, false, false),
            "none"
        );
        assert!(tag_is_newer("v9.0.0-beta", "1.3.3", false));
        assert!(!tag_is_newer("v1.3.3", "1.3.3", false));
    }

    #[test]
    fn url_trust_requires_https_github_host() {
        assert!(trusted_update_url(
            "https://github.com/o/r/releases/download/v1/HookIP.exe"
        ));
        assert!(trusted_update_url(
            "https://release-assets.githubusercontent.com/x/y"
        ));
        assert!(!trusted_update_url("http://github.com/x"));
        assert!(!trusted_update_url("https://github.com.evil.com/x"));
        assert!(!trusted_update_url("https://evilgithubusercontent.com/x"));
        assert!(!trusted_update_url("https://evil.com/github.com/x"));
        assert!(!trusted_update_url("javascript:alert(1)"));
        assert!(!trusted_update_url("https://evil.com@github.com/x"));
        assert!(url_allowed("https://gh-proxy.com/x", "gh-proxy.com"));
        assert!(!url_allowed("http://gh-proxy.com/x", "gh-proxy.com"));
    }

    #[test]
    fn json_parser_handles_escapes_and_nesting() {
        let parsed = parse_json(
            r#"{"a":"x\n\u0041\ud83d\ude00","b":[true,false,null,-1.2e3],"c":{"d":2}}"#,
        )
        .unwrap();
        assert_eq!(parsed.get("a").and_then(Json::as_str), Some("x\nA😀"));
        assert_eq!(parsed.get("b").unwrap().as_array_len_for_test(), 4);
        assert!(parse_json("{\"a\":}").is_err());
        assert!(parse_json("[1,2,]").is_err());
    }

    impl Json {
        fn as_array_len_for_test(&self) -> usize {
            match self {
                Json::Arr(items) => items.len(),
                _ => 0,
            }
        }
    }

    #[test]
    fn release_parsing_and_pairing() {
        let repo = "o/r";
        let body = r#"{
            "tag_name": "v2.0.0",
            "html_url": "https://github.com/o/r/releases/tag/v2.0.0",
            "prerelease": false,
            "body": "notes",
            "assets": [
                {"name":"HookIP_x64.exe","browser_download_url":"https://github.com/o/r/releases/download/v2.0.0/HookIP_x64.exe"},
                {"name":"HookIP.exe","browser_download_url":"https://github.com/o/r/releases/download/v2.0.0/HookIP.exe"},
                {"name":"HookIP.exe.sha256","browser_download_url":"https://github.com/o/r/releases/download/v2.0.0/HookIP.exe.sha256"}
            ]}"#;
        let info = release_from_json(body, "AMD64", repo).unwrap();
        assert_eq!(info.latest, "v2.0.0");
        assert_eq!(info.url, "https://github.com/o/r/releases/tag/v2.0.0");
        assert_eq!(
            info.asset.as_deref(),
            Some("https://github.com/o/r/releases/download/v2.0.0/HookIP.exe")
        );
        assert_eq!(
            info.sha_asset.as_deref(),
            Some("https://github.com/o/r/releases/download/v2.0.0/HookIP.exe.sha256")
        );
        let bad = concat!(
            "[{\"draft\":false,\"prerelease\":true,\"tag_name\":\"v9.0.0-beta\"},",
            "{\"draft\":false,\"prerelease\":false,\"tag_name\":\"v8.0.0\"}]"
        );
        assert_eq!(mirror_latest_tag(bad).as_deref(), Some("v8.0.0"));
        assert!(mirror_latest_tag("<html>").is_none());
        assert_eq!(
            tag_from_redirect_url(
                "https://github.com/o/r/releases/tag/v3.0.0?x=1"
            )
            .as_deref(),
            Some("v3.0.0")
        );
        assert!(tag_from_redirect_url("https://github.com/o/r/releases").is_none());
    }

    #[test]
    fn malformed_and_hostile_assets_do_not_crash() {
        let repo = "o/r";
        let body = r#"{"tag_name":"v2.0.0","assets":[null,"x",42,
            {"name":"HookIP-Test_x64.exe","browser_download_url":"https://github.com/o/r/HookIP-Test_x64.exe"},
            {"name":"HookIP_ARM64.exe","browser_download_url":"https://github.com/o/r/HookIP_ARM64.exe"},
            {"name":"HookIP_x64.exe","browser_download_url":"http://github.com/o/r/HookIP_x64.exe"}]}"#;
        let info = release_from_json(body, "AMD64", repo).unwrap();
        assert!(info.asset.is_none());
        assert!(info.sha_asset.is_none());
        let info2 = release_from_json("{bad", "AMD64", repo);
        assert!(info2.is_err());
    }
}
