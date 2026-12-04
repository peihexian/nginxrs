//! `ngx_http_mirror_module` at request time: the precontent phase duplicates the request.
//!
//! nginx creates a background subrequest for every `mirror` target
//! (`ngx_http_subrequest(r, &name, &r->args, &sr, NULL, NGX_HTTP_SUBREQUEST_BACKGROUND)`), and
//! the client's response never depends on it. The Rust core has no subrequest pipeline, so a
//! mirror is an independent connection to the same listener made by the engine itself: the
//! same method, the same query string, and — with `mirror_request_body on` — the same body.
//!
//! The mirror is deliberately best effort: a connection error is logged and never reported to
//! the client, which is what `NGX_HTTP_SUBREQUEST_BACKGROUND` guarantees.

use super::types::*;
use crate::core::http::RequestState;
use pingora_core::upstreams::peer::HttpPeer;
use pingora_http::RequestHeader;
use pingora_proxy::Session;

impl HttpCoreApp {
    /// `ngx_http_mirror_body_handler`: with `mirror_request_body on` the body is read before
    /// the subrequests start, so they see the same bytes as the original request.
    ///
    /// nginx buffers the body once (`r->request_body`) and marks it `preserve_body`; the
    /// returned bytes are those of the original request.
    pub(crate) async fn read_mirror_body(session: &mut Session) -> Vec<u8> {
        let mut body = Vec::new();
        while let Ok(Some(chunk)) = session.read_request_body().await {
            body.extend_from_slice(&chunk);
        }
        body
    }

    /// Start one background mirror request (`ngx_http_subrequest` with
    /// `NGX_HTTP_SUBREQUEST_BACKGROUND`).
    ///
    /// The request is copied into an owned task: the client's session cannot be held while its
    /// own response is produced.
    pub(crate) fn spawn_mirror(
        &self,
        ctx: &RequestContext,
        state: &RequestState,
        target: &str,
        args: &str,
        body: Vec<u8>,
    ) {
        let listen = ctx.listen.clone();
        let method = state.request.method.clone();
        let headers: Vec<(String, String)> = state
            .headers
            .iter()
            .filter_map(|(name, value)| {
                Some((name.as_str().to_string(), value.to_str().ok()?.to_string()))
            })
            .collect();
        let host = state.request.host.clone();
        let target = target.to_string();
        let args = args.to_string();
        tokio::spawn(async move {
            if let Err(error) = send_mirror(&listen, &method, &target, &args, &host, &headers, &body).await
            {
                // Background subrequests never influence the main request's response.
                log::warn!("mirror {target} failed: {error:#}");
            }
        });
    }
}

/// Send one mirrored request to the listener this engine serves.
async fn send_mirror(
    listen: &str,
    method: &http::Method,
    target: &str,
    args: &str,
    host: &str,
    headers: &[(String, String)],
    body: &[u8],
) -> anyhow::Result<()> {
    use pingora_core::connectors::TransportConnector;
    use pingora_core::protocols::http::v1::client::HttpSession;

    let peer = HttpPeer::new(listen, false, String::new());
    let connector = TransportConnector::new(None);
    let stream = connector.new_stream(&peer).await?;
    let mut session = HttpSession::new(stream);

    let uri = if args.is_empty() {
        target.to_string()
    } else {
        format!("{target}?{args}")
    };
    let mut request = RequestHeader::build(method.clone(), uri.parse::<http::Uri>()?.to_string().as_bytes(), None)?;
    if !host.is_empty() {
        request.insert_header("Host", host.to_string())?;
    }
    for (name, value) in headers {
        // Connection-specific fields belong to the original client connection
        // (`ngx_http_mirror_handler` passes `r->headers_in` to a subrequest, which nginx
        // re-frames for the internal request).
        if matches!(
            name.as_str(),
            "connection" | "keep-alive" | "proxy-connection" | "transfer-encoding" | "host" | "content-length"
        ) {
            continue;
        }
        if let (Ok(name), Ok(value)) = (
            http::header::HeaderName::from_bytes(name.as_bytes()),
            http::header::HeaderValue::from_str(value),
        ) {
            let _ = request.insert_header(name, value);
        }
    }
    if !body.is_empty() {
        request.insert_header("Content-Length", body.len().to_string())?;
    }
    session.write_request_header(Box::new(request)).await?;
    if body.is_empty() {
        session.finish_body().await?;
    } else {
        session.write_body(body).await?;
        session.finish_body().await?;
    }
    // The response is discarded: `sr->header_only = 1` in the C module.
    while let Ok(Some(_chunk)) = session.read_body_bytes().await {
        if session.is_body_done() {
            break;
        }
    }
    session.shutdown().await;
    Ok(())
}
