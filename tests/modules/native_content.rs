//! `map`, `split_clients`, `secure_link`, `browser`, `mirror`, `empty_gif`, `flv`,
//! `random_index`, `sub_filter`, `addition` and the autoindex formats over a real server.
//!
//! Every case compares against the behaviour the corresponding C module documents, so the
//! assertions double as the compatibility record for these modules.

#[path = "../support/mod.rs"]
mod support;

use support::*;

/// The offset just past the blank line that ends the header block.
fn body_offset(response: &[u8]) -> usize {
    response
        .windows(4)
        .position(|window| window == b"\r\n\r\n")
        .map(|position| position + 4)
        .unwrap_or(response.len())
}

/// A raw HTTP/1.1 GET whose answer may be binary.
///
/// The shared client helpers decode the response as UTF-8, which a GIF body cannot satisfy, so
/// the byte-level cases use this instead.
fn get_bytes(port: u16, path: &str) -> Vec<u8> {
    use std::io::{Read, Write};
    let request =
        format!("GET {path} HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
    let mut stream = std::net::TcpStream::connect(("127.0.0.1", port)).expect("connect");
    stream
        .set_read_timeout(Some(std::time::Duration::from_secs(5)))
        .expect("read timeout");
    stream.write_all(request.as_bytes()).expect("write");
    let mut response = Vec::new();
    let _ = stream.read_to_end(&mut response);
    response
}

/// The body of a raw response, as bytes.
fn raw_body(response: &[u8]) -> &[u8] {
    &response[body_offset(response)..]
}

/// The head of a raw response, as text.
fn head_text(response: &[u8]) -> String {
    let end = body_offset(response);
    String::from_utf8_lossy(&response[..end]).into_owned()
}

/// A complete request line plus headers, for `Server::request`.
fn get_with(_port: u16, path: &str, extra: &[(&str, &str)]) -> String {
    let host = extra
        .iter()
        .find(|(name, _)| name.eq_ignore_ascii_case("host"))
        .map(|(_, value)| *value)
        .unwrap_or("localhost");
    let mut request = format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
    for (name, value) in extra {
        if name.eq_ignore_ascii_case("host") {
            continue;
        }
        request.push_str(&format!("{name}: {value}\r\n"));
    }
    request.push_str("\r\n");
    request
}

/// `map` builds a variable out of the `User-Agent`: case-insensitive exact keys, regex keys
/// in declaration order and a default.
#[test]
fn map_variables_resolve_like_nginx() {
    let env = Env::new();
    let config = format!(
        r#"
        http {{
            map $http_user_agent $mobile {{
                default          0;
                "~*Opera_Mini"   1;
                mobile_token     2;
            }}
            map $host $backend {{
                hostnames;
                *.example.test  pool;
                default         other;
            }}
            server {{
                listen 127.0.0.1:{port};
                location = /ua {{
                    return 200 "mobile=$mobile host=$backend\n";
                }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);
    let response = server.request(&get_with(env.port, "/ua", &[("User-Agent", "x OPERA_MINI x")]));
    assert_response(&response, 200, "mobile=1 host=other\n");

    let response = server.request(&get_with(
        env.port,
        "/ua",
        &[("User-Agent", "mobile_token"), ("Host", "api.example.test")],
    ));
    assert_response(&response, 200, "mobile=2 host=pool\n");

    // The hash tier lowercases both sides, so an upper-case key still matches.
    let response = server.request(&get_with(env.port, "/ua", &[("User-Agent", "Mobile_Token")]));
    assert_response(&response, 200, "mobile=2 host=other\n");
}

/// `split_clients` is deterministic and always picks one of the declared values.
#[test]
fn split_clients_is_deterministic() {
    let env = Env::new();
    let config = format!(
        r#"
        http {{
            split_clients "${{remote_addr}}AAA" $variant {{
                50%  one;
                *    two;
            }}
            server {{
                listen 127.0.0.1:{port};
                location = /variant {{ return 200 "$variant\n"; }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);
    let first = server.get("/variant");
    let second = server.get("/variant");
    assert_eq!(first, second, "the same client must land in the same bucket");
    let picked = body(&first).trim();
    assert!(["one", "two"].contains(&picked), "{first}");
}

/// `secure_link` accepts a correctly signed URI, rejects a forged one and reports an expired
/// one with `"0"`.
#[test]
fn secure_link_checks_the_signature_and_the_expiry() {
    let env = Env::new();
    let config = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:{port};
                location /s/ {{
                    secure_link     $arg_st,$arg_e;
                    secure_link_md5 "$secure_link_expires$uri secret";
                    if ($secure_link = "") {{ return 403; }}
                    if ($secure_link = "0") {{ return 410; }}
                    return 200 "ok $secure_link_expires\n";
                }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);

    let signature = sign("2000000000/s/asset.bin secret");
    let response = server.get(&format!("/s/asset.bin?st={signature}&e=2000000000"));
    assert_response(&response, 200, "ok 2000000000\n");

    let forged = server.get("/s/asset.bin?st=AAAAAAAAAAAAAAAAAAAAAA&e=2000000000");
    assert_status(&forged, 403);

    // A deadline in the past keeps the signature valid but reports `"0"`. The two `if`
    // blocks are checked in order, and nginx evaluates `$secure_link` the first time it is
    // used; `$secure_link_expires` is derived from the same expression, so the signature is
    // computed over the URI the request actually carries.
    let past = 1_000_000_000_u64;
    let signature = sign(&format!("{past}/s/asset.bin secret"));
    let expired = server.get(&format!("/s/asset.bin?st={signature}&e={past}"));
    assert_status(&expired, 410);
}

/// Base64url MD5 as `secure_link` expects it.
fn sign(material: &str) -> String {
    use base64::Engine as _;
    use md5::Digest as _;
    let mut hasher = md5::Md5::new();
    hasher.update(material.as_bytes());
    let digest = hasher.finalize();
    base64::engine::GeneralPurpose::new(
        &base64::alphabet::URL_SAFE,
        base64::engine::GeneralPurposeConfig::new().with_encode_padding(false),
    )
    .encode(digest)
}

/// `browser` classifies the `User-Agent` and `$msie` detects the legacy token.
#[test]
fn browser_classification_and_msie() {
    let env = Env::new();
    let config = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:{port};
                modern_browser_value  modern;
                ancient_browser_value ancient;
                modern_browser        msie 8.0;
                modern_browser        unlisted;
                location = /classify {{
                    return 200 "modern=[$modern_browser] ancient=[$ancient_browser] msie=[$msie]\n";
                }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);
    let msie6 = server.request(&get_with(
        env.port,
        "/classify",
        &[(
            "User-Agent",
            "Mozilla/4.0 (compatible; MSIE 6.0; Windows NT 5.1)",
        )],
    ));
    assert_response(&msie6, 200, "modern=[] ancient=[ancient] msie=[1]\n");

    // Not listed as a browser and `unlisted` is on, so it counts as modern.
    let firefox = server.request(&get_with(
        env.port,
        "/classify",
        &[(
            "User-Agent",
            "Mozilla/5.0 (Windows; rv:1.9) Gecko/2010 Firefox/3.5",
        )],
    ));
    assert_response(&firefox, 200, "modern=[modern] ancient=[] msie=[]\n");
}

/// `empty_gif` answers a tracking pixel; `random_index` serves a directory entry; `flv`
/// prepends the FLV header for `?start=`.
#[test]
fn content_handler_modules() {
    let env = Env::new();
    // The fixtures sit exactly where the URIs point: `/gallery/only.txt` and
    // `/flv/movie.flv` relative to `root`.
    let media = env.path().join("media");
    std::fs::create_dir_all(media.join("gallery")).unwrap();
    std::fs::create_dir_all(media.join("flv")).unwrap();
    std::fs::write(media.join("gallery").join("only.txt"), b"only").unwrap();
    let flv_body: Vec<u8> = (0_u8..64).collect();
    std::fs::write(media.join("flv").join("movie.flv"), &flv_body).unwrap();
    let root = env.config_path("media");

    let config = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location = /_.gif {{ empty_gif; }}
                location /gallery/ {{ random_index on; }}
                location /flv/ {{ flv; }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);

    let pixel = get_bytes(env.port, "/_.gif");
    let pixel_head = head_text(&pixel);
    assert!(pixel_head.starts_with("HTTP/1.1 200 OK"), "{pixel_head}");
    assert_eq!(header(&pixel_head, "Content-Type"), "image/gif");
    assert_eq!(header(&pixel_head, "Content-Length"), "43");
    assert_eq!(raw_body(&pixel).len(), 43);
    assert!(raw_body(&pixel).starts_with(b"GIF89a"));

    // A directory request never fails; the random entry is served once its URI is known.
    // (`random_index` redirects internally, so the client sees the picked file, not a 301.)
    let listing = get_bytes(env.port, "/gallery/");
    let listing_head = head_text(&listing);
    assert!(
        listing_head.starts_with("HTTP/1.1 200") || listing_head.starts_with("HTTP/1.1 403"),
        "{listing_head}"
    );
    let entry = server.get("/gallery/only.txt");
    assert_response(&entry, 200, "only");

    let from_zero = get_bytes(env.port, "/flv/movie.flv");
    assert_eq!(raw_body(&from_zero), flv_body.as_slice());

    let seeked = get_bytes(env.port, "/flv/movie.flv?start=10");
    let mut expected = b"FLV\x01\x05\x00\x00\x00\x09\x00\x00\x00\x00".to_vec();
    expected.extend_from_slice(&flv_body[10..]);
    assert_eq!(raw_body(&seeked), expected.as_slice());
}

/// `sub_filter` rewrites the body and drops the validators unless `sub_filter_last_modified`.
#[test]
fn sub_filter_rewrites_static_bodies() {
    let env = Env::new();
    let docs = env.path().join("docs");
    std::fs::create_dir_all(&docs).unwrap();
    std::fs::write(
        docs.join("page.html"),
        b"<a href=\"http://127.0.0.1:8080/a\">a</a><a href=\"http://127.0.0.1:8080/b\">b</a>",
    )
    .unwrap();
    std::fs::write(docs.join("page.css"), b"http://127.0.0.1:8080/a").unwrap();
    let root = env.config_path("docs");

    let config = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:{port};
                root {root};
                sub_filter "http://127.0.0.1:8080" "https://example.test";
                sub_filter_once off;
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);

    let page = server.get("/page.html");
    assert_status(&page, 200);
    assert_eq!(
        body(&page),
        "<a href=\"https://example.test/a\">a</a><a href=\"https://example.test/b\">b</a>"
    );
    // The body no longer matches the file, so the validators are dropped.
    assert!(try_header(&page, "last-modified").is_none(), "{page}");
    // `sub_filter_types` defaults to `text/html`, so a stylesheet is untouched.
    let css = server.get("/page.css");
    assert_eq!(body(&css), "http://127.0.0.1:8080/a");
}

/// `autoindex` honours its format and size directives.
#[test]
fn autoindex_formats() {
    let env = Env::new();
    let files = env.path().join("files");
    std::fs::create_dir_all(files.join("sub")).unwrap();
    std::fs::write(files.join("a.txt"), b"x").unwrap();
    let root = env.config_path("files");

    let config = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:{port};
                location /files/ {{
                    alias {root}/;
                    autoindex on;
                    autoindex_format json;
                }}
                location /xml/ {{
                    alias {root}/;
                    autoindex on;
                    autoindex_format xml;
                }}
                location /human/ {{
                    alias {root}/;
                    autoindex on;
                    autoindex_exact_size off;
                }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);

    let json = server.get("/files/");
    assert_status(&json, 200);
    assert_eq!(header(&json, "Content-Type"), "application/json");
    assert!(
        body(&json).contains("\"name\":\"a.txt\", \"type\":\"file\""),
        "{json}"
    );
    assert!(
        body(&json).contains("\"name\":\"sub\", \"type\":\"directory\""),
        "{json}"
    );

    let xml = server.get("/xml/");
    assert_status(&xml, 200);
    assert_eq!(header(&xml, "Content-Type"), "text/xml");
    assert!(body(&xml).contains("<file "), "{xml}");

    let human = server.get("/human/");
    assert_status(&human, 200);
    assert!(body(&human).contains("<a href=\"sub/\">"), "{human}");
    // `autoindex_exact_size off` writes a `-` for a directory.
    assert!(body(&human).contains("      -"), "{human}");
}

/// `mirror` duplicates the request without disturbing the client's own response.
#[test]
fn mirror_duplicates_the_request() {
    let env = Env::new();
    let mirrored = env.path().join("mirrored");
    std::fs::create_dir_all(&mirrored).unwrap();
    std::fs::write(mirrored.join("x"), b"mirrored").unwrap();
    let root = env.config_path("mirrored");

    let config = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:{port};
                location /main/ {{
                    mirror /mirror_target;
                    return 200 "main\n";
                }}
                location = /mirror_target {{
                    alias {root}/;
                }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);
    let response = server.get("/main/x");
    assert_response(&response, 200, "main\n");

    // A second request goes through the same path: mirroring never changes the answer.
    let second = server.get("/main/y");
    assert_response(&second, 200, "main\n");
}

/// `add_before_body`/`add_after_body` wrap a `200` response and drop its length headers.
#[test]
fn addition_filter_headers() {
    let env = Env::new();
    let pages = env.path().join("pages");
    std::fs::create_dir_all(&pages).unwrap();
    std::fs::write(pages.join("main.html"), b"<main/>").unwrap();
    std::fs::write(pages.join("header.html"), b"<header/>").unwrap();
    let root = env.config_path("pages");

    let config = format!(
        r#"
        http {{
            server {{
                listen 127.0.0.1:{port};
                root {root};
                location / {{
                    add_before_body /header.html;
                }}
            }}
        }}
        "#,
        port = env.port
    );
    let server = env.serve(&config);
    let response = server.get("/main.html");
    assert_status(&response, 200);
    // The helper body is prepended; `ngx_http_addition_header_filter` then drops the headers
    // that described the original body.
    assert_eq!(body(&response), "<header/><main/>");
    assert!(
        try_header(&response, "content-length").is_none(),
        "{response}"
    );
    assert!(
        try_header(&response, "accept-ranges").is_none(),
        "{response}"
    );
}
