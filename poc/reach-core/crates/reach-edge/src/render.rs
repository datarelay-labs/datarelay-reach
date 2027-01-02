//! The nginx file of a Reach. Every value in it was checked before (`Settings::problems`), so none can end a directive.
use crate::{Http, Settings};
use std::path::Path;

/// An address people and links may still use. They are sent on to the current one.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Former {
    pub host: String,
    pub https_port: u16,
    pub certificate: String,
}

pub struct Files<'a> {
    pub chain: &'a Path,
    pub key: &'a Path,
}

pub struct Site<'a> {
    pub settings: &'a Settings,
    /// Names this configuration. The Core sees it on every request that came in through it.
    pub revision: u64,
    pub files: Files<'a>,
    pub core: &'a str,
    pub webroot: &'a Path,
    pub former: Vec<(&'a Former, Files<'a>)>,
    /// Names Let's Encrypt is about to ask for, which this Reach does not serve yet.
    pub challenged: &'a [String],
}

const HEAD: &str = "# Written by reach-edge from what an administrator chose in Reach (Administration > Network, HTTPS).\n# Changes made here are lost with the next one made there.\n";

fn acme(webroot: &Path) -> String {
    format!(
        "    location ^~ /.well-known/acme-challenge/ {{\n        root {};\n        default_type text/plain;\n        try_files $uri =404;\n    }}\n",
        webroot.display()
    )
}

/// The Core answers to its own address only and takes nobody's word for who is asking.
fn proxied(site: &Site<'_>) -> String {
    let (core, revision) = (site.core, site.revision);
    let mut out = format!(
        "    default_type text/plain;
    access_log off;
    add_header Cache-Control \"no-store\" always;
    add_header X-Content-Type-Options \"nosniff\" always;
    proxy_http_version 1.1;
    proxy_set_header Host {core};
    proxy_set_header Connection \"\";
    proxy_set_header X-Forwarded-For \"\";
    proxy_set_header X-Forwarded-Host \"\";
    proxy_set_header X-Forwarded-Proto \"\";
    proxy_set_header Forwarded \"\";
    proxy_set_header X-Reach-Edge \"{revision}\";
    proxy_connect_timeout 2s;
    proxy_send_timeout 15s;
    proxy_buffering off;
    proxy_max_temp_file_size 0;
    proxy_intercept_errors on;
    error_page 502 504 =503 /__reach/offline;
"
    );
    let kib = |bytes: usize| format!("{}k", bytes.div_ceil(1024));
    let (call, file_call) = (kib(crate::limits::CALL), kib(crate::limits::FILE_CALL));
    for (location, body, read) in [
        // A call that carries a chunk of a file. The Core tells such a call from the others and holds those to less.
        ("= /mcp", file_call.as_str(), "90s"),
        (
            r"~ ^/(register|token|revoke|\.well-known/oauth-protected-resource(/mcp)?|\.well-known/oauth-authorization-server)$",
            call.as_str(),
            "90s",
        ),
        // Connecting an AI client waits here for the person to agree.
        ("= /authorize", call.as_str(), "330s"),
        // The Administration pages: a certificate with its chain and key is larger than a form.
        ("^~ /native-login/member/api/", "256k", "120s"),
        ("^~ /native-login/", "16k", "30s"),
    ] {
        out.push_str(&format!(
            "    location {location} {{\n        client_max_body_size {body};\n        client_body_buffer_size {body};\n        proxy_read_timeout {read};\n        proxy_pass http://{core};\n    }}\n"
        ));
    }
    out.push_str(&format!(
        "    location ~ ^/reach(/|$) {{
        limit_except GET {{ deny all; }}
        proxy_read_timeout 30s;
        proxy_pass http://{core};
    }}
    location = / {{ return 302 /native-login/member/; }}
    location = /__reach/edge {{
        default_type application/json;
        return 200 '{{\"revision\":{revision}}}';
    }}
    location = /__reach/offline {{
        internal;
        return 503 \"DataRelay Reach is starting or not running. Try again in a moment.\\n\";
    }}
    location / {{ return 404; }}
"
    ));
    out
}

fn tls(port: u16, host: &str, files: &Files<'_>) -> String {
    format!(
        "    listen {port} ssl;
    listen [::]:{port} ssl;
    server_name {host};
    ssl_certificate {};
    ssl_certificate_key {};
    ssl_protocols TLSv1.2 TLSv1.3;
",
        files.chain.display(),
        files.key.display()
    )
}

/// Whether what is served answers Let's Encrypt for this name already: on port 80, the only one it asks on.
pub fn answers_for(settings: &Settings, name: &str) -> bool {
    settings.http == Http::Redirect && settings.http_port == 80 && settings.host == name
}

pub fn nginx(site: &Site<'_>) -> String {
    let s = site.settings;
    let mut out = format!("{HEAD}# Revision {}.\n", site.revision);
    match s.http {
        Http::Off => (),
        Http::Redirect => out.push_str(&format!(
            "server {{\n    listen {port};\n    listen [::]:{port};\n    server_name {host};\n{acme}    location / {{ return 302 {origin}$request_uri; }}\n}}\n",
            port = s.http_port,
            host = s.host,
            acme = acme(site.webroot),
            origin = s.origin(),
        )),
        Http::TrustedProxy => {
            let allowed: String = s
                .trusted_proxies
                .iter()
                .map(|block| format!("    allow {block};\n"))
                .collect();
            // The proxy in front says that people came to it by HTTPS. A request that did not is not taken.
            out.push_str(&format!(
                "server {{\n    listen {port};\n    listen [::]:{port};\n    server_name {host};\n{allowed}    deny all;\n    if ($http_x_forwarded_proto != \"https\") {{ return 403; }}\n{body}}}\n",
                port = s.http_port,
                host = s.host,
                body = proxied(site),
            ));
        }
    }
    let challenged: Vec<_> = site
        .challenged
        .iter()
        .filter(|name| !answers_for(s, name))
        .cloned()
        .collect();
    if !challenged.is_empty() {
        // Let's Encrypt asks on port 80 only.
        out.push_str(&format!(
            "server {{\n    listen 80;\n    listen [::]:80;\n    server_name {};\n{}    location / {{ return 404; }}\n}}\n",
            challenged.join(" "),
            acme(site.webroot)
        ));
    }
    out.push_str(&format!(
        "server {{\n{}{}}}\n",
        tls(s.https_port, &s.host, &site.files),
        proxied(site)
    ));
    for (former, files) in &site.former {
        if (former.host.as_str(), former.https_port) == (s.host.as_str(), s.https_port) {
            continue;
        }
        let origin = s.origin();
        out.push_str(&format!(
            "server {{\n{}    access_log off;
    location = /__reach/edge {{
        default_type application/json;
        return 200 '{{\"movedTo\":\"{origin}\",\"revision\":{revision}}}';
    }}
    location ~ ^/(mcp|register|token|revoke|\\.well-known/) {{
        default_type application/json;
        return 410 '{{\"error\":\"moved\",\"message\":\"This Reach is at {origin} now. Connect the AI client with {origin}/mcp.\"}}';
    }}
    location / {{ return 302 {origin}$request_uri; }}\n}}\n",
            tls(former.https_port, &former.host, files),
            revision = site.revision
        ));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::settings;

    fn text(settings: &Settings, former: &[Former], challenged: &[String]) -> String {
        let files = || Files {
            chain: Path::new("/c/fullchain.pem"),
            key: Path::new("/c/privkey.pem"),
        };
        nginx(&Site {
            settings,
            revision: 7,
            files: files(),
            core: "127.0.0.1:18548",
            webroot: Path::new("/var/www/acme"),
            former: former.iter().map(|f| (f, files())).collect(),
            challenged,
        })
    }

    #[test]
    fn a_call_with_a_chunk_of_a_file_is_let_through_and_other_requests_keep_the_small_size() {
        let conf = text(&settings(), &[], &[]);
        let place = |start: &str| {
            let from = conf.find(start).unwrap();
            conf[from..from + conf[from..].find('}').unwrap()].to_owned()
        };
        let largest = crate::limits::FILE_CALL.div_ceil(1024);
        assert!(place("location = /mcp {").contains(&format!("client_max_body_size {largest}k;")));
        for start in ["location ~ ^/(register|", "location = /authorize"] {
            assert!(
                place(start).contains("client_max_body_size 64k;"),
                "{start}"
            );
        }
    }

    #[test]
    fn the_core_is_told_the_revision_and_nothing_the_caller_says_about_itself() {
        let conf = text(&settings(), &[], &[]);
        assert!(conf.contains("proxy_set_header X-Reach-Edge \"7\";"));
        for header in [
            "X-Forwarded-For",
            "X-Forwarded-Host",
            "X-Forwarded-Proto",
            "Forwarded",
        ] {
            assert!(conf.contains(&format!("proxy_set_header {header} \"\";")));
        }
        assert!(conf.contains("return 302 https://reach.example$request_uri;"));
        assert_eq!(conf.matches("ssl_certificate_key").count(), 1);
    }

    #[test]
    fn a_former_address_sends_people_on_and_tells_machines_where() {
        let mut now = settings();
        now.https_port = 8443;
        let former = [Former {
            host: "reach.example".into(),
            https_port: 443,
            certificate: "c1".into(),
        }];
        let conf = text(&now, &former, &[]);
        assert!(conf.contains("listen 443 ssl;") && conf.contains("listen 8443 ssl;"));
        assert!(conf.contains("return 302 https://reach.example:8443$request_uri;"));
        assert!(conf.contains("Connect the AI client with https://reach.example:8443/mcp."));
        // The address that is current again is not sent anywhere.
        let conf = text(&settings(), &former, &[]);
        assert_eq!(conf.matches("listen 443 ssl;").count(), 1);
    }

    #[test]
    fn a_challenge_is_answered_on_port_80_wherever_the_redirect_stands() {
        let host = [settings().host];
        let mut s = settings();
        // The redirect stands on port 80 and answers it itself.
        assert_eq!(text(&s, &[], &host).matches("listen 80;").count(), 1);
        s.http_port = 8080;
        let conf = text(&s, &[], &host);
        let own = &conf[conf.find("listen 80;").unwrap()..];
        let own = &own[..own.find("return 404;").unwrap()];
        assert!(own.contains("server_name reach.example;") && own.contains("acme-challenge"));
        assert!(!text(&s, &[], &[]).contains("listen 80;"));
    }

    #[test]
    fn nginx_serves_a_challenge_on_the_port_80_listener() {
        use std::{
            fs,
            io::{Read, Write},
            net::{TcpListener, TcpStream},
            process::Command,
            time::{Duration, Instant},
        };
        let nginx = Path::new("/usr/sbin/nginx");
        if !nginx.exists() {
            return;
        }
        let mut s = settings();
        s.http_port = 8080;
        let rendered = text(&s, &[], std::slice::from_ref(&s.host));
        // Exercise just the challenge server, without the TLS files or any upstream.
        let server = rendered
            .split("server {")
            .find(|block| block.contains("listen 80;"))
            .unwrap();
        let root = tempfile::tempdir().unwrap();
        let dir = root.path();
        fs::create_dir_all(dir.join(".well-known/acme-challenge")).unwrap();
        fs::write(dir.join(".well-known/acme-challenge/proof"), "answer").unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let block = server
            .replace("listen 80;", &format!("listen {addr};"))
            .replace("listen [::]:80;", "")
            .replace("/var/www/acme", dir.to_str().unwrap());
        fs::write(dir.join("nginx.conf"), format!("daemon off; master_process off; pid nginx.pid; error_log stderr; events {{}} http {{ access_log off; client_body_temp_path body; proxy_temp_path proxy; fastcgi_temp_path fastcgi; uwsgi_temp_path uwsgi; scgi_temp_path scgi; server {{{block} }}")).unwrap();
        drop(listener);
        struct Server(std::process::Child);
        impl Drop for Server {
            fn drop(&mut self) {
                let _ = self.0.kill();
                let _ = self.0.wait();
            }
        }
        let mut child = Server(
            Command::new(nginx)
                .current_dir(dir)
                .args(["-p", "./", "-c", "nginx.conf", "-e", "stderr"])
                .spawn()
                .unwrap(),
        );
        let until = Instant::now() + Duration::from_secs(3);
        let mut socket = loop {
            if let Ok(stream) = TcpStream::connect(addr) {
                break stream;
            }
            assert!(child.0.try_wait().unwrap().is_none() && Instant::now() < until);
            std::thread::sleep(Duration::from_millis(10));
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(3)))
            .unwrap();
        write!(
            socket,
            "GET /.well-known/acme-challenge/proof HTTP/1.0\r\nHost: {}\r\n\r\n",
            s.host
        )
        .unwrap();
        let mut response = String::new();
        socket.read_to_string(&mut response).unwrap();
        assert!(
            response.starts_with("HTTP/1.1 200 ") && response.ends_with("\r\n\r\nanswer"),
            "{response}"
        );
    }

    #[test]
    fn a_plain_listener_is_off_redirects_or_serves_the_named_proxy_only() {
        let mut s = settings();
        s.http = Http::Off;
        assert!(!text(&s, &[], &[]).contains("listen 80;"));
        s.http = Http::TrustedProxy;
        s.trusted_proxies = vec!["10.0.0.5".into()];
        let conf = text(&s, &[], &[]);
        let plain = &conf[..conf.find("ssl_certificate").unwrap()];
        let (allow, deny) = (plain.find("allow 10.0.0.5;"), plain.find("deny all;"));
        assert!(allow.is_some() && allow < deny);
        assert!(plain.contains("if ($http_x_forwarded_proto != \"https\") { return 403; }"));
    }
}
