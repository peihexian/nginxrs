//! `ngx_http_flv_module`: serve FLV files that players can start at an offset.
//!
//! ```nginx
//! location /videos/ {
//!     flv;
//! }
//! ```
//!
//! A player asks for `/videos/movie.flv?start=1234`; nginx answers with the FLV header
//! followed by the file starting at byte `1234`, so the player can seek without downloading
//! the beginning. `start` is read from the query string (`ngx_http_arg`); a missing, invalid or
//! out-of-range value serves the file from the beginning.
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_flv_module.c`.

use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use crate::modules::static_files::file::{MapMode, MapOutcome, map_request_path};
use anyhow::Result;
use bytes::Bytes;
use http::StatusCode;
use http::header::{
    ACCEPT_RANGES, CONTENT_LENGTH, CONTENT_TYPE, ETAG, LAST_MODIFIED,
};
use pingora_core::Result as PingoraResult;
use pingora_http::ResponseHeader;
use pingora_proxy::Session;
use std::path::{Path, PathBuf};
use std::time::UNIX_EPOCH;
use tokio::fs::File;
use tokio::io::{AsyncReadExt, AsyncSeekExt};

pub const MODULE_NAME: &str = "ngx_http_flv_module";

/// `static u_char ngx_flv_header[] = "FLV\x1\x5\0\0\0\x9\0\0\0\0";`
pub const FLV_HEADER: &[u8] = b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00";

/// `flv;`
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FlvConf {
    pub enabled: bool,
}

impl LocationConf for FlvConf {}

/// The decision `ngx_http_flv_handler` reached.
#[derive(Debug)]
pub enum FlvOutcome {
    /// `NGX_DECLINED`: another content handler applies.
    Decline,
    /// `NGX_HTTP_NOT_ALLOWED`.
    NotAllowed,
    /// The mapped path is not a regular file: `404` for the FLV handler.
    NotFound,
    /// Serve this file from `start`, prefixed with the FLV header when `start > 0`.
    Serve { path: PathBuf, start: u64, size: u64 },
}

/// `ngx_http_arg(r, "start", 5, &value)` over the raw query string.
pub fn query_argument<'a>(query: &'a str, name: &str) -> Option<&'a str> {
    for pair in query.split('&') {
        let (key, value) = match pair.split_once('=') {
            Some((key, value)) => (key, value),
            None => (pair, ""),
        };
        if key == name {
            return Some(value);
        }
    }
    None
}

/// `ngx_http_flv_handler`'s decision, without touching the filesystem.
///
/// `exists` reports whether the mapped path is a regular file of the given size.
pub fn decide(
    conf: &FlvConf,
    method: &http::Method,
    uri: &str,
    query: &str,
    exists: impl Fn(&Path) -> Option<u64>,
    mapped: &Path,
) -> FlvOutcome {
    if !conf.enabled {
        return FlvOutcome::Decline;
    }
    if method != http::Method::GET && method != http::Method::HEAD {
        return FlvOutcome::NotAllowed;
    }
    // `if (r->uri.data[r->uri.len - 1] == '/') return NGX_DECLINED;`
    if uri.ends_with('/') {
        return FlvOutcome::Decline;
    }
    let Some(size) = exists(mapped) else {
        return FlvOutcome::NotFound;
    };
    let mut start = 0_u64;
    if let Some(value) = query_argument(query, "start") {
        // `ngx_atoof`: a value that is not a non-negative number, or is past the end,
        // restarts from the beginning.
        if let Ok(parsed) = value.parse::<u64>()
            && parsed < size
        {
            start = parsed;
        }
    }
    FlvOutcome::Serve {
        path: mapped.to_path_buf(),
        start,
        size,
    }
}

/// Serve the FLV response (`ngx_http_flv_handler` tail).
async fn serve(
    session: &mut Session,
    path: &Path,
    start: u64,
    size: u64,
    head: bool,
) -> PingoraResult<()> {
    // `len = sizeof(ngx_flv_header) - 1 + len - start` when `start > 0`.
    let length = if start > 0 {
        FLV_HEADER.len() as u64 + size - start
    } else {
        size
    };
    let metadata = tokio::fs::metadata(path).await.map_err(|error| {
        pingora_core::Error::explain(
            pingora_core::ErrorType::InternalError,
            format!("cannot stat {}: {error}", path.display()),
        )
    })?;
    let mut response = ResponseHeader::build(StatusCode::OK, None)?;
    response.insert_header(CONTENT_LENGTH, length.to_string())?;
    response.insert_header(CONTENT_TYPE, "video/x-flv")?;
    if let Ok(modified) = metadata.modified() {
        response.insert_header(LAST_MODIFIED, httpdate::fmt_http_date(modified))?;
        // `ngx_http_set_etag`: the size and mtime, exactly as the static module does.
        let nanos = modified
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        response.insert_header(ETAG, format!("\"{:x}-{:x}\"", metadata.len(), nanos))?;
    }
    // `r->allow_ranges = 1`.
    response.insert_header(ACCEPT_RANGES, "bytes")?;
    session
        .write_response_header(Box::new(response), head || length == 0)
        .await?;
    if head || length == 0 {
        return Ok(());
    }
    if start > 0 {
        session
            .write_response_body(Some(Bytes::from_static(FLV_HEADER)), false)
            .await?;
    }
    let mut file = File::open(path).await.map_err(|error| {
        pingora_core::Error::explain(
            pingora_core::ErrorType::InternalError,
            format!("cannot open {}: {error}", path.display()),
        )
    })?;
    file.seek(std::io::SeekFrom::Start(start))
        .await
        .map_err(|error| {
            pingora_core::Error::explain(pingora_core::ErrorType::InternalError, error.to_string())
        })?;
    let mut remaining = size - start;
    let mut buffer = vec![0_u8; 64 * 1024];
    while remaining > 0 {
        let want = remaining.min(buffer.len() as u64) as usize;
        let read = file.read(&mut buffer[..want]).await.map_err(|error| {
            pingora_core::Error::explain(pingora_core::ErrorType::InternalError, error.to_string())
        })?;
        if read == 0 {
            break;
        }
        remaining -= read as u64;
        session
            .write_response_body(Some(Bytes::copy_from_slice(&buffer[..read])), false)
            .await?;
    }
    session.finish_body().await?;
    Ok(())
}

/// Content handler: returns `true` when a response was written.
pub async fn handle(
    ctx: &mut crate::modules::ctx::ModuleCtx<'_>,
    conf: &FlvConf,
    root: &Path,
    mode: &MapMode,
) -> PingoraResult<bool> {
    let uri = ctx.state.request.path.clone();
    let query = ctx.state.request.args.clone();
    let mapped = match map_request_path(root, mode, &uri) {
        MapOutcome::Path(path) => path,
        _ => return Ok(false),
    };
    let probe = mapped.clone();
    let head = ctx.session.req_header().method == http::Method::HEAD;
    let outcome = {
        let metadata = tokio::fs::metadata(&probe).await.ok();
        decide(
            conf,
            &ctx.session.req_header().method.clone(),
            &uri,
            &query,
            |path| {
                metadata
                    .as_ref()
                    .filter(|metadata| metadata.is_file())
                    .filter(|_| path == probe.as_path())
                    .map(|metadata| metadata.len())
            },
            &mapped,
        )
    };
    match outcome {
        FlvOutcome::Decline => Ok(false),
        FlvOutcome::NotAllowed => {
            crate::modules::respond::text(
                ctx.session,
                StatusCode::METHOD_NOT_ALLOWED,
                "405 Not Allowed\n",
                &[],
            )
            .await?;
            Ok(true)
        }
        FlvOutcome::NotFound => {
            // `NGX_HTTP_NOT_FOUND`: the special response handler answers it.
            crate::modules::respond::text(
                ctx.session,
                StatusCode::NOT_FOUND,
                "404 Not Found\n",
                &[],
            )
            .await?;
            Ok(true)
        }
        FlvOutcome::Serve { path, start, size } => {
            serve(ctx.session, &path, start, size, head).await?;
            Ok(true)
        }
    }
}

pub struct FlvModule;

impl Module for FlvModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            // `NGX_HTTP_LOC_CONF|NGX_CONF_NOARGS`.
            name: "flv",
            contexts: &[Context::Location],
            handler: parse_flv,
        }]
    }
}

fn parse_flv(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(0)?;
    view.update_conf::<FlvConf>(|conf| conf.enabled = true)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn enabled() -> FlvConf {
        FlvConf { enabled: true }
    }

    #[test]
    fn a_start_offset_prefixes_the_flv_header() {
        let path = Path::new("/srv/movie.flv");
        let outcome = decide(
            &enabled(),
            &http::Method::GET,
            "/movie.flv",
            "start=1234",
            |_| Some(10_000),
            path,
        );
        match outcome {
            FlvOutcome::Serve { start, size, .. } => {
                assert_eq!(start, 1234);
                assert_eq!(size, 10_000);
            }
            other => panic!("unexpected {other:?}"),
        }
    }

    #[test]
    fn a_missing_or_out_of_range_start_uses_the_whole_file() {
        let path = Path::new("/srv/movie.flv");
        for query in ["", "other=1", "start=abc", "start=10000", "start=99999"] {
            match decide(
                &enabled(),
                &http::Method::GET,
                "/movie.flv",
                query,
                |_| Some(10_000),
                path,
            ) {
                FlvOutcome::Serve { start, .. } => assert_eq!(start, 0, "{query}"),
                other => panic!("{query}: unexpected {other:?}"),
            }
        }
    }

    #[test]
    fn non_get_methods_and_directory_uris_decline() {
        let path = Path::new("/srv/movie.flv");
        assert!(matches!(
            decide(
                &enabled(),
                &http::Method::POST,
                "/movie.flv",
                "",
                |_| Some(1),
                path
            ),
            FlvOutcome::NotAllowed
        ));
        assert!(matches!(
            decide(&enabled(), &http::Method::GET, "/videos/", "", |_| Some(1), path),
            FlvOutcome::Decline
        ));
        assert!(matches!(
            decide(
                &enabled(),
                &http::Method::GET,
                "/movie.flv",
                "",
                |_| None,
                path
            ),
            FlvOutcome::NotFound
        ));
    }

    #[test]
    fn query_arguments_are_parsed_like_ngx_http_arg() {
        assert_eq!(query_argument("a=1&start=42&b=2", "start"), Some("42"));
        assert_eq!(query_argument("start", "start"), Some(""));
        assert_eq!(query_argument("a=1", "start"), None);
    }

    #[test]
    fn the_flv_header_matches_the_c_module() {
        assert_eq!(FLV_HEADER, b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00");
        assert_eq!(FLV_HEADER.len(), 13);
    }
}
