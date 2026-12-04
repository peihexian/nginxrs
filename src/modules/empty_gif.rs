//! `ngx_http_empty_gif_module`: answer with a one-pixel transparent GIF.
//!
//! ```nginx
//! location = /_.gif {
//!     empty_gif;
//! }
//! ```
//!
//! Used as a tracking pixel. The body is the exact 43-byte GIF nginx ships
//! (`ngx_empty_gif`), the `Content-Type` is `image/gif`, and — like the C module — only `GET`
//! and `HEAD` are served (`405` otherwise) and the response carries a fixed `Last-Modified`
//! (`23349600`, i.e. 1970-09-28 21:20:00 GMT) so clients can cache it.

use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;
use bytes::Bytes;
use http::StatusCode;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, LAST_MODIFIED};
use pingora_core::Result as PingoraResult;
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use std::time::{Duration, UNIX_EPOCH};

pub const MODULE_NAME: &str = "ngx_http_empty_gif_module";

/// `empty_gif;` — the location answers with the transparent pixel.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct EmptyGifConf {
    pub enabled: bool,
}

impl LocationConf for EmptyGifConf {}

/// `ngx_empty_gif`: the minimal single-pixel transparent GIF (43 bytes).
pub const EMPTY_GIF: &[u8] = b"\
GIF89a\
\x01\x00\x01\x00\x80\x01\x00\
\x00\x00\x00\xff\xff\xff\
\x21\xf9\x04\x01\x00\x00\x01\x00\
\x2c\x00\x00\x00\x00\x01\x00\x01\x00\x00\
\x02\x02\x4c\x01\x00\
\x3b";

/// `r->headers_out.last_modified_time = 23349600`.
pub const LAST_MODIFIED_SECONDS: u64 = 23_349_600;

/// `ngx_http_empty_gif_handler`: serve the pixel (`405` for other methods).
pub async fn handle(session: &mut Session, conf: &EmptyGifConf) -> PingoraResult<bool> {
    if !conf.enabled {
        return Ok(false);
    }
    let method = session.req_header().method.clone();
    if method != http::Method::GET && method != http::Method::HEAD {
        crate::modules::respond::text(session, StatusCode::METHOD_NOT_ALLOWED, "405 Not Allowed\n", &[])
            .await?;
        return Ok(true);
    }
    let head = method == http::Method::HEAD;
    let mut response = ResponseHeader::build(StatusCode::OK, None)?;
    response.insert_header(CONTENT_TYPE, "image/gif")?;
    response.insert_header(CONTENT_LENGTH, EMPTY_GIF.len().to_string())?;
    response.insert_header(
        LAST_MODIFIED,
        httpdate::fmt_http_date(UNIX_EPOCH + Duration::from_secs(LAST_MODIFIED_SECONDS)),
    )?;
    session
        .write_response_header(Box::new(response), head)
        .await?;
    if !head {
        session
            .write_response_body(Some(Bytes::from_static(EMPTY_GIF)), true)
            .await?;
    }
    Ok(true)
}

pub struct EmptyGifModule;

impl Module for EmptyGifModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            // `NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS`.
            name: "empty_gif",
            contexts: &[Context::Location],
            handler: parse_empty_gif,
        }]
    }
}

fn parse_empty_gif(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(0)?;
    view.update_conf::<EmptyGifConf>(|conf| conf.enabled = true)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_pixel_is_the_43_byte_gif_nginx_ships() {
        assert_eq!(EMPTY_GIF.len(), 43);
        assert!(EMPTY_GIF.starts_with(b"GIF89a"));
        assert_eq!(*EMPTY_GIF.last().unwrap(), 0x3b, "GIF trailer");
        // Magic constants copied from `ngx_http_empty_gif_module.c`.
        assert_eq!(&EMPTY_GIF[6..14], b"\x01\x00\x01\x00\x80\x01\x00\x00");
        assert_eq!(&EMPTY_GIF[37..42], b"\x02\x02\x4c\x01\x00");
    }

    #[test]
    fn the_directive_is_location_only() {
        let registry = crate::modules::Registry::default_modules();
        assert!(registry.is_known("empty_gif"));
        assert!(registry.resolve("empty_gif", Context::Location).is_some());
        assert!(registry.resolve("empty_gif", Context::Server).is_none());
    }
}
