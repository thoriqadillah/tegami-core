//! Open tracking (Tegami): the pixel added to sent mail, and keeping our own reading of
//! it from counting as an open.
//!
//! The app sets the pixel server and secret with [`set`]; until then nothing is tracked.
//! A token is `b64url(JSON) + "." + b64url(HMAC-SHA256(that b64url text, secret))`,
//! as `tegami-pixel/src/token.ts` makes and checks it.

use aws_lc_rs::hmac;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use std::sync::RwLock;

struct Pixel {
    /// No trailing slash.
    server: String,
    secret: String,
}

static PIXEL: RwLock<Option<Pixel>> = RwLock::new(None);

/// Tracks sent mail through `server` with `secret`; `None` (or either empty) stops it.
pub fn set(pixel: Option<(&str, &str)>) {
    let pixel = pixel
        .map(|(server, secret)| (server.trim().trim_end_matches('/'), secret.trim()))
        .filter(|(server, secret)| !server.is_empty() && !secret.is_empty())
        .map(|(server, secret)| Pixel {
            server: server.to_string(),
            secret: secret.to_string(),
        });
    *PIXEL.write().unwrap_or_else(|e| e.into_inner()) = pixel;
}

/// Whether sent mail gets a pixel.
pub fn armed() -> bool {
    PIXEL.read().unwrap_or_else(|e| e.into_inner()).is_some()
}

/// Where our pixels start, when set: `https://host/open/`.
fn prefix() -> Option<String> {
    let pixel = PIXEL.read().unwrap_or_else(|e| e.into_inner());
    pixel.as_ref().map(Pixel::prefix)
}

impl Pixel {
    fn prefix(&self) -> String {
        format!("{}/open/", self.server)
    }

    fn add(&self, html: &str, message_id: &str, to: &str, subject: &str, sent_at: u64) -> String {
        let token = sign(message_id, to, subject, sent_at, &self.secret);
        let img = format!(
            "<img src=\"{}{token}.png\" width=\"1\" height=\"1\" alt=\"\" style=\"border:0;width:1px;height:1px\">",
            self.prefix()
        );
        let at = html
            .to_ascii_lowercase()
            .rfind("</body>")
            .unwrap_or(html.len());
        format!("{}{img}{}", &html[..at], &html[at..])
    }
}

/// `html` without the `<img>` tags that load a pixel from `prefix`.
fn strip_with<'a>(prefix: Option<String>, html: &'a str) -> std::borrow::Cow<'a, str> {
    let Some(prefix) = prefix.filter(|p| html.contains(p.as_str())) else {
        return html.into();
    };
    let lower = html.to_ascii_lowercase();
    let mut out = String::with_capacity(html.len());
    let mut kept = 0;
    let mut from = 0;
    while let Some(found) = html[from..].find(&prefix).map(|at| from + at) {
        // The tag it is in: the last `<img` before it, up to the next `>`.
        let tag = lower[kept..found].rfind("<img").map(|at| kept + at);
        let end = html[found..].find('>').map(|at| found + at + 1);
        match (tag, end) {
            (Some(tag), Some(end)) if !html[tag..found].contains('>') => {
                out.push_str(&html[kept..tag]);
                kept = end;
                from = end;
            }
            // Not in an <img> (a link, plain text): left as it is.
            _ => from = found + prefix.len(),
        }
    }
    out.push_str(&html[kept..]);
    out.into()
}

/// `html` without our pixels: a reply or forward quotes the email before it, pixel and
/// all, and opening it would count as opening that one again.
pub(crate) fn strip(html: &str) -> std::borrow::Cow<'_, str> {
    strip_with(prefix(), html)
}

fn scrub_with<'a>(prefix: Option<String>, html: &'a str) -> std::borrow::Cow<'a, str> {
    match prefix {
        Some(prefix) if html.contains(&prefix) => html.replace(&prefix, "data:,").into(),
        _ => html.into(),
    }
}

#[derive(serde::Serialize)]
struct Token<'a> {
    message_id: &'a str,
    /// Who it went to, comma-separated (the server splits it).
    #[serde(skip_serializing_if = "str::is_empty")]
    recipient: &'a str,
    subject: &'a str,
    /// When it was sent, Unix milliseconds: the server leaves out the opens right after,
    /// which are Gmail fetching it as it arrives.
    #[serde(skip_serializing_if = "is_zero")]
    sent_at: u64,
}

fn is_zero(n: &u64) -> bool {
    *n == 0
}

fn sign(message_id: &str, to: &str, subject: &str, sent_at: u64, secret: &str) -> String {
    let json = serde_json::to_vec(&Token {
        message_id,
        recipient: to,
        subject,
        sent_at,
    })
    .unwrap_or_default();
    let payload = URL_SAFE_NO_PAD.encode(json);
    let key = hmac::Key::new(hmac::HMAC_SHA256, secret.as_bytes());
    let tag = hmac::sign(&key, payload.as_bytes());
    format!("{payload}.{}", URL_SAFE_NO_PAD.encode(tag.as_ref()))
}

/// `html` with the pixel for `message_id` (with its angle brackets, as the header has it)
/// at the end of its body; `None` when nothing is tracked. `to`: the To and Cc addresses,
/// never Bcc, as anyone who gets it can read the token.
pub(crate) fn add(html: &str, message_id: &str, to: &[&str], subject: &str) -> Option<String> {
    let pixel = PIXEL.read().unwrap_or_else(|e| e.into_inner());
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_millis() as u64);
    Some(pixel.as_ref()?.add(html, message_id, &to.join(","), subject, now))
}

/// Tells the server that the email whose pixel names `ours` was sent as `theirs` (Gmail
/// gives what it sends its own Message-ID), so its opens are kept under the id the app
/// knows it by. Blocking (network); a failure is only logged: the email has gone either way.
pub(crate) fn alias(ours: &str, theirs: &str) {
    if ours == theirs {
        return;
    }
    let Some((url, secret)) = PIXEL
        .read()
        .unwrap_or_else(|e| e.into_inner())
        .as_ref()
        .map(|p| (format!("{}/alias", p.server), p.secret.clone()))
    else {
        return;
    };
    let sent = crate::http::agent()
        .post(&url)
        .set("Authorization", &format!("Bearer {secret}"))
        .timeout(std::time::Duration::from_secs(20))
        .send_json(serde_json::json!({ "ours": ours, "theirs": theirs }));
    if sent.is_err() {
        eprintln!("tegami: the pixel server was not told a sent email's Gmail id");
    }
}

/// The Message-ID a tracked message was built with: its first header (`Outgoing::to_rfc822`).
pub(crate) fn message_id_of(raw: &[u8]) -> Option<&str> {
    let rest = raw.strip_prefix(b"Message-ID: ")?;
    let end = rest.windows(2).position(|w| w == b"\r\n")?;
    std::str::from_utf8(&rest[..end]).ok()
}

/// Whether `url` is one of our pixels: never fetched here, or our own reading would count
/// as an open.
pub fn is_ours(url: &str) -> bool {
    prefix().is_some_and(|prefix| url.starts_with(&prefix))
}

/// `html` with our pixels pointing nowhere (an empty `data:` image), for showing mail we
/// sent, or that quotes it.
// ponytail: matches the server URL as it is set now; a pixel from an older server address,
// or one a recipient's client rewrote (Gmail's image proxy), still loads.
pub fn scrub(html: &str) -> std::borrow::Cow<'_, str> {
    scrub_with(prefix(), html)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_token_matches_the_servers_byte_for_byte() {
        // From tegami-pixel: sign({message_id: "<m1@tegami>", subject: "Hi ✓"}, "s3cret").
        assert_eq!(
            sign("<m1@tegami>", "", "Hi ✓", 0, "s3cret"),
            "eyJtZXNzYWdlX2lkIjoiPG0xQHRlZ2FtaT4iLCJzdWJqZWN0IjoiSGkg4pyTIn0.ZrHQPkf55QuIOYa8r7PHRqJu6wM266x6qpqL4VRzvJI"
        );
    }

    #[test]
    fn a_token_names_who_it_went_to() {
        // From tegami-pixel: sign({message_id: "<m1@tegami>", recipient: "a@x.com,b@y.com",
        // subject: "Hi", sent_at: 1798170000000}, "s3cret").
        assert_eq!(
            sign("<m1@tegami>", "a@x.com,b@y.com", "Hi", 1_798_170_000_000, "s3cret"),
            "eyJtZXNzYWdlX2lkIjoiPG0xQHRlZ2FtaT4iLCJyZWNpcGllbnQiOiJhQHguY29tLGJAeS5jb20iLCJzdWJqZWN0IjoiSGkiLCJzZW50X2F0IjoxNzk4MTcwMDAwMDAwfQ.zy_qoeKVV3iwFXDL0gRfvc6rqo7RKqkevED-cDcJ1wE"
        );
    }

    #[test]
    fn a_quoted_pixel_is_taken_out() {
        let p = Some("https://px.example/open/".to_string());
        let quoted = "<p>Re</p><blockquote><p>Hi</p><IMG width=\"1\" src=\"https://px.example/open/t.png\" alt=\"\"></blockquote>";
        assert_eq!(strip_with(p.clone(), quoted), "<p>Re</p><blockquote><p>Hi</p></blockquote>");
        // Twice over, and a link to it stays.
        let both = "<img src=\"https://px.example/open/a.png\">x<img src=\"https://px.example/open/b.png\">";
        assert_eq!(strip_with(p.clone(), both), "x");
        let link = "<a href=\"https://px.example/open/a.png\">a</a><img src=\"y.png\">";
        assert_eq!(strip_with(p.clone(), link), link);
        assert_eq!(strip_with(None, quoted), quoted);
    }

    #[test]
    fn a_tracked_message_names_its_id_first() {
        assert_eq!(message_id_of(b"Message-ID: <a@x>\r\nTo: b@y\r\n"), Some("<a@x>"));
        assert_eq!(message_id_of(b"To: b@y\r\nMessage-ID: <a@x>\r\n"), None);
    }

    #[test]
    fn the_pixel_goes_in_the_body_and_never_loads_here() {
        // The global setting is left alone: other tests build mail in parallel.
        let pixel = Pixel {
            server: "https://px.example".into(),
            secret: "s".into(),
        };
        let html = pixel.add("<html><body><p>Hi</p></BODY></html>", "<m@x>", "a@x.com", "Hi", 1);
        assert!(html.starts_with("<html><body><p>Hi</p><img src=\"https://px.example/open/"));
        assert!(html.ends_with("></BODY></html>"));
        assert!(!scrub_with(Some(pixel.prefix()), &html).contains("https://px.example"));
        assert_eq!(scrub_with(None, &html), html);
    }
}
