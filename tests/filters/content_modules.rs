//! `index`, `valid_referers`, `json_set` and `charset` against real requests.

#[path = "../support/mod.rs"]
mod support;

use support::http::{
    assert_response, body, header, is_gzip_encoded, raw_head, raw_request, request, status,
    try_header,
};
use support::Env;

fn site(env: &Env) -> String {
    let root = env.path().join("html");
    std::fs::create_dir_all(root.join("docs")).unwrap();
    std::fs::write(root.join("index.html"), "root index").unwrap();
    std::fs::write(root.join("docs").join("index.htm"), "docs index").unwrap();
    std::fs::write(root.join("fallback.txt"), "fallback").unwrap();
    root.to_string_lossy().replace('\\', "/")
}

#[test]
fn index_serves_the_first_existing_file() {
    let env = Env::new();
    let root = site(&env);
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location / {{ index index.html; }}
                location /docs/ {{ index missing.html index.htm; }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    let response = request(port, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_response(&response, 200, "root index");
    // The second entry answers once the first is missing.
    let response = request(
        port,
        "GET /docs/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_response(&response, 200, "docs index");
}

#[test]
fn index_redirects_to_an_absolute_entry() {
    let env = Env::new();
    let root = site(&env);
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location /empty/ {{ index /fallback.txt; }}
                location = /fallback.txt {{ }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    let response = request(
        port,
        "GET /empty/ HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&response), 200, "{response}");
    assert_eq!(body(&response), "fallback");
}

#[test]
fn index_declines_for_non_get_methods_keeps_405() {
    let env = Env::new();
    let root = site(&env);
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location / {{ }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    let response = request(
        port,
        "DELETE / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&response), 405, "{response}");
}

#[test]
fn valid_referers_marks_invalid_referers() {
    let env = Env::new();
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            server {{
                listen 127.0.0.1:{port};
                location / {{
                    valid_referers none blocked server_names *.example.com ~[.](google|bing)[.];
                    if ($invalid_referer) {{ return 403; }}
                    return 200 "ok";
                }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    // No `Referer` at all: `none` allows it.
    let response = request(port, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_response(&response, 200, "ok");
    // A subdomain wildcard matches.
    let response = request(
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\nReferer: https://www.example.com/page\r\nConnection: close\r\n\r\n",
    );
    assert_response(&response, 200, "ok");
    // A regex matches case-insensitively.
    let response = request(
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\nReferer: http://WWW.GOOGLE.SEARCH/x\r\nConnection: close\r\n\r\n",
    );
    assert_response(&response, 200, "ok");
    // An unknown host is rejected by the `if`.
    let response = request(
        port,
        "GET / HTTP/1.1\r\nHost: localhost\r\nReferer: http://evil.invalid/x\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&response), 403, "{response}");
}

#[test]
fn json_set_extracts_fields() {
    let env = Env::new();
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            json_set $user $response_body "user.name";
            json_set $first_tag $response_body "tags[0]";
            json_set $whole $response_body "user";
            server {{
                listen 127.0.0.1:{port};
                location / {{
                    set $response_body '{{"user":{{"name":"ada","id":7}},"tags":["x","y"]}}';
                    return 200 "$user/$first_tag/$whole";
                }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    let response = request(port, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(
        body(&response),
        "ada/x/{\"name\":\"ada\",\"id\":7}",
        "{response}"
    );
}

#[test]
fn json_set_invalid_document_yields_empty_values() {
    let env = Env::new();
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            json_set $user $response_body "user.name";
            server {{
                listen 127.0.0.1:{port};
                location / {{
                    set $response_body 'not json';
                    return 200 "[$user]";
                }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    let response = request(port, "GET / HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    assert_eq!(body(&response), "[]", "{response}");
}

#[test]
fn charset_declares_without_a_map() {
    let env = Env::new();
    let root = site(&env);
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location / {{ charset gbk; }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    let response = request(
        port,
        "GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert_eq!(status(&response), 200, "{response}");
    assert_eq!(header(&response, "Content-Type"), "text/html; charset=gbk", "{response}");
}

#[test]
fn charset_recode_decodes_utf8_to_a_mapped_byte() {
    let env = Env::new();
    let root = env.path().join("html");
    std::fs::create_dir_all(&root).unwrap();
    // `C4` in the map stands for U+4F60, encoded as UTF-8 on disk.
    std::fs::write(root.join("cn.html"), "\u{4F60}").unwrap();
    let root = root.to_string_lossy().replace('\\', "/");
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            charset_map gbk utf-8 {{ C4 E4BDA0; }}
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location / {{
                    charset gbk;
                    source_charset utf-8;
                }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    let raw = raw_request(
        port,
        "GET /cn.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    let head = raw_head(&raw);
    assert!(head.contains("charset=gbk"), "{head}");
    let body_start = raw
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
        .unwrap_or(raw.len());
    assert_eq!(&raw[body_start..], b"\xC4".as_slice());
}

#[test]
fn charset_leaves_an_already_declared_type_alone() {
    let env = Env::new();
    let root = site(&env);
    let port = env.port;
    let config = format!(
        r#"
        http {{
            access_log off;
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location / {{
                    charset gbk;
                    charset_types text/plain;
                }}
            }}
        }}
        "#,
    );
    let _server = env.start(&config);
    // `text/html` is not in the explicit list, but it is always included
    // (`ngx_http_charset_default_types` is merged in).
    let response = request(
        port,
        "GET /index.html HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n",
    );
    assert!(header(&response, "Content-Type").contains("charset=gbk"), "{response}");
    let _ = is_gzip_encoded;
}
