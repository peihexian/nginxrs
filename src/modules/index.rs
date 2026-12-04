//! `ngx_http_index_module`: answer a `/`-terminated URI with an index file.
//!
//! The module is a **content handler** placed before the static handler: for `GET`, `HEAD`
//! and `POST` on a URI ending in `/` it tries each `index` entry in order
//!
//! 1. an entry starting with `/` is an internal redirect to that URI (`index /fallback`);
//! 2. otherwise the file `<mapped path><entry>` is tested, and the request is internally
//!    redirected to the matching URI so the regular handlers (static, SSI, `error_page`, …)
//!    serve it — that is why `index index.html` and `index $geo` both end up in the same
//!    place;
//! 3. when nothing matches the handler declines: a directory without an index becomes
//!    `autoindex` or `403`, a missing path stays `404`.
//!
//! Default: `index index.html` (`NGX_HTTP_DEFAULT_INDEX`).

use crate::core::variables::Template;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use anyhow::Result;

pub const MODULE_NAME: &str = "ngx_http_index_module";

/// `NGX_HTTP_DEFAULT_INDEX` — the single entry a fresh configuration gets.
pub const DEFAULT_INDEX: &str = "index.html";

pub struct IndexModule;

impl Module for IndexModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            name: "index",
            contexts: &[Context::Http, Context::Server, Context::Location],
            handler: parse_index,
        }]
    }
}

/// `ngx_http_index_loc_conf_t`.
#[derive(Clone, Debug)]
pub struct IndexConf {
    /// `index a.html b.html;` — a later directive replaces the whole list
    /// (`ngx_array_push` into the same array, so entries of one statement accumulate).
    pub indices: Vec<Template>,
}

impl Default for IndexConf {
    fn default() -> Self {
        Self {
            indices: vec![Template::parse(DEFAULT_INDEX).expect("default index is a literal")],
        }
    }
}

impl LocationConf for IndexConf {
    fn inherit(&self) -> bool {
        true
    }
}

fn parse_index(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    if directive.has_block() || directive.args.is_empty() {
        return Err(directive.error("expected one or more index files"));
    }
    let mut entries = Vec::new();
    let last = directive.args.len() - 1;
    for (position, argument) in directive.args.iter().enumerate() {
        if argument.starts_with('/') && position != last {
            // `only the last index in "index" directive should be absolute`
            log::warn!(
                "{}:{}: only the last index in \"index\" directive should be absolute",
                directive.file.display(),
                directive.line
            );
        }
        if argument.is_empty() {
            return Err(directive.error(format!(
                "index \"{argument}\" in \"index\" directive is invalid"
            )));
        }
        let template = Template::parse(argument)
            .map_err(|error| directive.error(format!("invalid index \"{argument}\": {error}")))?;
        entries.push(template);
    }
    view.update_conf::<IndexConf>(|conf| conf.indices = entries)?;
    Ok(())
}

/// The index list for a location: the module's own value, else the built-in default.
pub fn indices(location: &crate::modules::location::Location) -> Vec<Template> {
    location
        .get::<IndexConf>()
        .map(|conf| conf.indices.clone())
        .unwrap_or_else(|| IndexConf::default().indices)
}

/// What the handler decided.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum IndexOutcome {
    /// `ngx_http_internal_redirect` to this URI (absolute entry).
    Redirect(String),
    /// Redirect to the location-mapped index URI (`uri + entry`, in location terms).
    /// The caller resolves it through location matching again.
    Serve(String),
    /// `NGX_DECLINED`: the static handler continues.
    Decline,
}

/// `ngx_http_index_handler` decision, without touching the filesystem.
///
/// `exists` reports whether a mapped index file is a regular file; the caller supplies it so
/// the decision stays a pure function.
pub fn decide(
    conf_indices: &[Template],
    state: &crate::core::http::RequestState,
    method: &http::Method,
    exists: impl Fn(&str) -> bool,
) -> IndexOutcome {
    // `if (r->uri.data[r->uri.len - 1] != '/') return NGX_DECLINED;`
    if !state.request.path.ends_with('/') {
        return IndexOutcome::Decline;
    }
    // `if (!(r->method & (GET|HEAD|POST))) return NGX_DECLINED;`
    if !matches!(
        *method,
        http::Method::GET | http::Method::HEAD | http::Method::POST
    ) {
        return IndexOutcome::Decline;
    }
    for entry in conf_indices {
        let name = entry.eval(state);
        if name.is_empty() {
            continue;
        }
        if name.starts_with('/') {
            return IndexOutcome::Redirect(name);
        }
        if exists(&name) {
            return IndexOutcome::Serve(name);
        }
    }
    IndexOutcome::Decline
}

/// `ngx_http_index_handler` as a content handler.
///
/// Returns `Some(true)` when the response was written; `None` lets the static handler run.
pub async fn handle(
    ctx: &mut crate::modules::ctx::ModuleCtx<'_>,
    root: &std::path::Path,
    mode: &crate::modules::static_files::file::MapMode,
    uri: &str,
) -> anyhow::Result<Option<bool>> {
    let list = indices(ctx.location);
    let method = ctx.session.req_header().method.clone();
    if !uri.ends_with('/') {
        return Ok(None);
    }
    if !matches!(
        method,
        http::Method::GET | http::Method::HEAD | http::Method::POST
    ) {
        return Ok(None);
    }
    for entry in &list {
        let name = entry.eval(ctx.state);
        if name.is_empty() {
            continue;
        }
        if name.starts_with('/') {
            // `index /fallback`: nginx redirects to the absolute URI.
            return restart(ctx, &name).await.map(Some);
        }
        // Test the mapped file (`ngx_http_map_uri_to_path` + the entry).
        let Some(plain) = mode.map(root, uri) else {
            continue;
        };
        let candidate = plain.join(&name);
        if let Ok(metadata) = tokio::fs::metadata(&candidate).await
            && metadata.is_file()
        {
            return restart(ctx, &index_uri(uri, &name)).await.map(Some);
        }
    }
    Ok(None)
}

/// `ngx_http_internal_redirect`: rewrite the URI and let location lookup run again.
async fn restart(ctx: &mut crate::modules::ctx::ModuleCtx<'_>, uri: &str) -> anyhow::Result<bool> {
    let _ = crate::modules::uri::set_uri(ctx.session.req_header_mut(), uri);
    // `ngx_http_internal_redirect` restarts from `FIND_CONFIG` with the new URI.
    ctx.redirect(uri);
    Ok(true)
}

/// The index URI for the location: `r->uri` plus the entry (`ngx_http_index_module`
/// keeps the request args and lets the redirect resolve them again).
pub fn index_uri(uri: &str, name: &str) -> String {
    format!("{uri}{name}")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(path: &str) -> crate::core::http::RequestState {
        let request = pingora_http::RequestHeader::build("GET", path.as_bytes(), None).unwrap();
        crate::core::http::RequestState::new(
            crate::core::http::ConnectionState {
                listen: "127.0.0.1:80".into(),
                peer_ip: Some("127.0.0.1".parse().unwrap()),
                peer_port: 1000,
                local_ip: Some("127.0.0.1".parse().unwrap()),
                local_port: 80,
                scheme: "http".into(),
                tls: false,
            },
            crate::core::http::RequestLine::from_header(&request),
            Default::default(),
            &[],
        )
    }

    fn indices(list: &[&str]) -> Vec<Template> {
        list.iter()
            .map(|entry| Template::parse(entry).unwrap())
            .collect()
    }

    #[test]
    fn the_default_list_is_index_html() {
        let conf = IndexConf::default();
        assert_eq!(conf.indices.len(), 1);
        assert_eq!(conf.indices[0].source(), DEFAULT_INDEX);
    }

    #[test]
    fn only_slash_uris_are_indexed() {
        let request = state("/page.html");
        assert_eq!(
            decide(&indices(&["index.html"]), &request, &http::Method::GET, |_| true),
            IndexOutcome::Decline
        );
        let request = state("/");
        assert_eq!(
            decide(&indices(&["index.html"]), &request, &http::Method::GET, |_| true),
            IndexOutcome::Serve("index.html".to_string())
        );
    }

    #[test]
    fn only_get_head_and_post_are_indexed() {
        let request = state("/");
        for method in [http::Method::GET, http::Method::HEAD, http::Method::POST] {
            assert_eq!(
                decide(&indices(&["index.html"]), &request, &method, |_| true),
                IndexOutcome::Serve("index.html".to_string())
            );
        }
        for method in [http::Method::PUT, http::Method::DELETE, http::Method::OPTIONS] {
            assert_eq!(
                decide(&indices(&["index.html"]), &request, &method, |_| true),
                IndexOutcome::Decline
            );
        }
    }

    #[test]
    fn the_first_existing_entry_wins() {
        let request = state("/");
        let list = indices(&["missing.html", "present.html", "fallback.html"]);
        assert_eq!(
            decide(&list, &request, &http::Method::GET, |name| name == "present.html"),
            IndexOutcome::Serve("present.html".to_string())
        );
    }

    #[test]
    fn an_absolute_entry_redirects() {
        let request = state("/");
        let list = indices(&["missing.html", "/status"]);
        assert_eq!(
            decide(&list, &request, &http::Method::GET, |_| false),
            IndexOutcome::Redirect("/status".to_string())
        );
    }

    #[test]
    fn variables_are_expanded_in_entries() {
        let mut request = state("/");
        request.overrides.set("lang", b"zh".to_vec());
        let list = indices(&["index.$lang.html"]);
        assert_eq!(
            decide(&list, &request, &http::Method::GET, |name| name == "index.zh.html"),
            IndexOutcome::Serve("index.zh.html".to_string())
        );
    }

    #[test]
    fn nothing_matching_declines() {
        let request = state("/");
        assert_eq!(
            decide(&indices(&["a.html"]), &request, &http::Method::GET, |_| false),
            IndexOutcome::Decline
        );
    }

    #[test]
    fn index_uri_appends_the_entry() {
        assert_eq!(index_uri("/docs/", "index.html"), "/docs/index.html");
        assert_eq!(index_uri("/", "index.html"), "/index.html");
    }

    #[test]
    fn directives_replace_the_list() {
        let registry = crate::modules::Registry::default_modules();
        let directives = crate::core::syntax::parse_str("index a.html b.html; index c.html;").unwrap();
        let mut states: Vec<crate::core::state::StateSlot> = vec![(
            "main",
            crate::core::state::StateInstance::new(crate::config::MainState::default()),
        )];
        let mut location = crate::modules::location::Location::new();
        for directive in &directives {
            let mut access = crate::core::state::StateAccess::new(&mut states);
            registry
                .dispatch(
                    directive,
                    Context::Location,
                    std::path::Path::new("."),
                    &mut access,
                    Some(&mut location),
                )
                .unwrap();
        }
        let conf = location.get::<IndexConf>().unwrap();
        assert_eq!(conf.indices.len(), 1);
        assert_eq!(conf.indices[0].source(), "c.html");
    }

    #[test]
    fn empty_entries_are_rejected() {
        let registry = crate::modules::Registry::default_modules();
        let directives = crate::core::syntax::parse_str("index \"\";").unwrap();
        let mut states: Vec<crate::core::state::StateSlot> = vec![(
            "main",
            crate::core::state::StateInstance::new(crate::config::MainState::default()),
        )];
        let mut location = crate::modules::location::Location::new();
        let mut access = crate::core::state::StateAccess::new(&mut states);
        assert!(
            registry
                .dispatch(
                    &directives[0],
                    Context::Location,
                    std::path::Path::new("."),
                    &mut access,
                    Some(&mut location),
                )
                .is_err()
        );
    }
}
