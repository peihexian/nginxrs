//! `ngx_http_random_index_module`: answer a directory with a random file from it.
//!
//! ```nginx
//! location /gallery/ {
//!     random_index on;      # default: off
//! }
//! ```
//!
//! Nginx source: `c/nginx/src/http/modules/ngx_http_random_index_module.c`. The handler runs at
//! `NGX_HTTP_CONTENT_PHASE`, ahead of the index/static handlers:
//!
//! * only a `/`-terminated URI is handled, and only for `GET`, `HEAD` and `POST`;
//! * the directory entries are collected, every name starting with `.` is skipped, and one is
//!   picked with `ngx_random() % n`;
//! * the request is internally redirected to `uri + name`, so the picked file goes through the
//!   normal content handlers.

use crate::core::value::parse_on_off;
use crate::core::{Context, DirectiveSpec, Module, ModuleKind};
use crate::modules::location::LocationConf;
use crate::modules::registry::DirectiveView;
use crate::modules::static_files::file::MapMode;
use anyhow::Result;
use std::path::Path;

pub const MODULE_NAME: &str = "ngx_http_random_index_module";

/// `ngx_http_random_index_loc_conf_t`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct RandomIndexConf {
    /// `random_index on|off;` (default `off`).
    pub enable: bool,
}

impl LocationConf for RandomIndexConf {}

/// `NGX_HTTP_RANDOM_INDEX_PREALLOCATE`.
pub const PREALLOCATE: usize = 50;

/// `ngx_http_random_index_handler`'s decision before the filesystem is touched.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RandomIndexOutcome {
    /// `NGX_DECLINED`: the static/index handlers continue.
    Decline,
    /// `ngx_http_internal_redirect(r, &uri, &args)` with the picked name appended.
    Redirect(String),
}

/// Whether the handler applies to this request at all.
pub fn applies(conf: &RandomIndexConf, method: &http::Method, uri: &str) -> bool {
    conf.enable
        && uri.ends_with('/')
        && matches!(
            *method,
            http::Method::GET | http::Method::HEAD | http::Method::POST
        )
}

/// `ngx_http_random_index_handler` over a directory listing.
///
/// `entries` are the directory's file names; `pick` selects one index in `0..entries.len()` so
/// the choice stays testable (the production caller passes `rand::random`).
pub fn decide<P: Fn(usize) -> usize>(
    conf: &RandomIndexConf,
    method: &http::Method,
    uri: &str,
    entries: impl IntoIterator<Item = String>,
    pick: P,
) -> RandomIndexOutcome {
    if !applies(conf, method, uri) {
        return RandomIndexOutcome::Decline;
    }
    // Every name starting with `.` is skipped (`ngx_http_random_index_error` only reports the
    // stat failure; the C loop's `name.data[0] == '.'` test precedes it).
    let names: Vec<String> = entries
        .into_iter()
        .filter(|name| !name.starts_with('.'))
        .collect();
    if names.is_empty() {
        return RandomIndexOutcome::Decline;
    }
    let index = pick(names.len()) % names.len();
    RandomIndexOutcome::Redirect(format!("{uri}{}", names[index]))
}

/// Run the handler against the filesystem.
///
/// Returns `Some(new_uri)` for an internal redirect, `None` to let the next handler run.
pub async fn handle(
    ctx: &mut crate::modules::ctx::ModuleCtx<'_>,
    conf: &RandomIndexConf,
    root: &Path,
    mode: &MapMode,
) -> PingoraResult<Option<String>> {
    let uri = ctx.state.request.path.clone();
    let method = ctx.session.req_header().method.clone();
    if !applies(conf, &method, &uri) {
        return Ok(None);
    }
    let Some(directory) = mode.map(root, &uri) else {
        return Ok(None);
    };
    let mut entries = Vec::new();
    let Ok(mut reader) = tokio::fs::read_dir(&directory).await else {
        return Ok(None);
    };
    while let Ok(Some(entry)) = reader.next_entry().await {
        let name = entry.file_name().to_string_lossy().into_owned();
        // `ngx_http_random_index_error`: a name that cannot be stat'ed is skipped.
        let is_file = tokio::fs::metadata(directory.join(&name))
            .await
            .is_ok_and(|metadata| metadata.is_file());
        if is_file {
            entries.push(name);
        }
    }
    match decide(conf, &method, &uri, entries, |length| {
        if length == 0 { 0 } else { rand::random::<usize>() % length }
    }) {
        RandomIndexOutcome::Decline => Ok(None),
        RandomIndexOutcome::Redirect(target) => {
            let _ = crate::modules::uri::set_uri(ctx.session.req_header_mut(), &target);
            ctx.redirect(&target);
            Ok(Some(target))
        }
    }
}

type PingoraResult<T> = pingora_core::Result<T>;

pub struct RandomIndexModule;

impl Module for RandomIndexModule {
    fn name(&self) -> &'static str {
        MODULE_NAME
    }

    fn kind(&self) -> ModuleKind {
        ModuleKind::Http
    }

    fn directives(&self) -> Vec<DirectiveSpec> {
        vec![DirectiveSpec {
            // `NGX_HTTP_LOC_CONF|NGX_CONF_FLAG`.
            name: "random_index",
            contexts: &[Context::Location],
            handler: parse_random_index,
        }]
    }
}

fn parse_random_index(view: &mut DirectiveView<'_>) -> Result<()> {
    let directive = view.directive;
    directive.expect_args(1)?;
    let enabled = parse_on_off(directive, &directive.args[0])?;
    view.update_conf::<RandomIndexConf>(|conf| conf.enable = enabled)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(list: &[&str]) -> Vec<String> {
        list.iter().map(|name| (*name).to_string()).collect()
    }

    #[test]
    fn only_slash_uris_for_get_head_and_post() {
        let conf = RandomIndexConf { enable: true };
        assert!(!applies(&conf, &http::Method::GET, "/gallery"));
        assert!(applies(&conf, &http::Method::GET, "/gallery/"));
        assert!(applies(&conf, &http::Method::HEAD, "/gallery/"));
        assert!(applies(&conf, &http::Method::POST, "/gallery/"));
        assert!(!applies(&conf, &http::Method::PUT, "/gallery/"));
        assert!(!applies(&RandomIndexConf { enable: false }, &http::Method::GET, "/g/"));
    }

    #[test]
    fn a_name_is_appended_to_the_uri() {
        let conf = RandomIndexConf { enable: true };
        let outcome = decide(
            &conf,
            &http::Method::GET,
            "/gallery/",
            names(&["a.jpg", "b.jpg", "c.jpg"]),
            |_| 1,
        );
        assert_eq!(outcome, RandomIndexOutcome::Redirect("/gallery/b.jpg".into()));
    }

    #[test]
    fn dot_files_are_skipped() {
        let conf = RandomIndexConf { enable: true };
        let outcome = decide(
            &conf,
            &http::Method::GET,
            "/g/",
            names(&[".hidden", "..", "visible.txt"]),
            |_| 0,
        );
        assert_eq!(outcome, RandomIndexOutcome::Redirect("/g/visible.txt".into()));
    }

    #[test]
    fn an_empty_directory_declines() {
        let conf = RandomIndexConf { enable: true };
        assert_eq!(
            decide(&conf, &http::Method::GET, "/g/", Vec::new(), |_| 0),
            RandomIndexOutcome::Decline
        );
        assert_eq!(
            decide(&conf, &http::Method::GET, "/g/", names(&[".only"]), |_| 0),
            RandomIndexOutcome::Decline
        );
    }

    #[test]
    fn the_pick_index_wraps() {
        let conf = RandomIndexConf { enable: true };
        let outcome = decide(
            &conf,
            &http::Method::GET,
            "/one/",
            names(&["only.txt"]),
            |_| 99,
        );
        assert_eq!(outcome, RandomIndexOutcome::Redirect("/one/only.txt".into()));
    }
}
