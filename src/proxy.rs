//! One loopback listener per wrapper, with a fixed destination list.
//! Only the host helper owns the listener. MXC enforces the socket boundary.
use crate::Error;
use http_body_util::{BodyExt, Empty, combinators::BoxBody};
use hyper::{
    Method, Request, Response, StatusCode, Uri,
    body::{Bytes, Incoming},
    header::{CONNECTION, HOST, PROXY_AUTHORIZATION, UPGRADE},
    service::service_fn,
};
use hyper_util::rt::TokioIo;
use std::{
    convert::Infallible,
    net::{IpAddr, Ipv4Addr, Ipv6Addr},
    pin::Pin,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    task::{Context, Poll},
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf, copy_bidirectional, join, split},
    net::{TcpListener, TcpStream, lookup_host},
    runtime::{Builder, Runtime},
    sync::Semaphore,
    time::timeout,
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(60);
/// How long a tunnel may stay silent in both directions.
const TUNNEL_TIMEOUT: Duration = Duration::from_secs(300);
const ACCEPT_RETRY: Duration = Duration::from_millis(10);

type Body = BoxBody<Bytes, hyper::Error>;

pub(super) struct Proxy {
    pub url: String,
    _runtime: Runtime,
}

pub(super) fn valid_host(host: &str) -> bool {
    host.parse::<IpAddr>().is_ok()
        || (host.len() <= 253
            && host.split('.').all(|label| {
                !label.is_empty()
                    && label.len() <= 63
                    && !label.starts_with('-')
                    && !label.ends_with('-')
                    && label
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-')
            }))
}

fn allowed(uri: &Uri, hosts: &[String]) -> bool {
    let Some(authority) = uri.authority() else {
        return false;
    };
    if authority.as_str().contains('@') {
        return false;
    }
    let host = authority.host();
    // port_u16() returns None for both absent and malformed ports. Only
    // an omitted port can use the HTTP default.
    if authority.as_str() != host {
        let Some(port) = authority
            .as_str()
            .strip_prefix(host)
            .and_then(|s| s.strip_prefix(':'))
        else {
            return false;
        };
        if !port.bytes().all(|b| b.is_ascii_digit()) || !matches!(authority.port_u16(), Some(1..)) {
            return false;
        }
    }
    hosts
        .iter()
        .any(|name| host.trim_matches(['[', ']']).eq_ignore_ascii_case(name))
}

fn status(code: StatusCode) -> Response<Body> {
    let mut response = Response::new(Empty::new().map_err(|never| match never {}).boxed());
    *response.status_mut() = code;
    response
}

/// The IPv4 address that a translator or tunnel reaches through this IPv6 address: compatible
/// (which covers `::` and `::1`), mapped, translated, NAT64 and 6to4 forms.
fn embedded_ipv4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    let from = |high: u16, low: u16| Ipv4Addr::from_bits((u32::from(high) << 16) | u32::from(low));
    match address.segments() {
        [0, 0, 0, 0, 0, 0 | 0xffff, high, low]
        | [0, 0, 0, 0, 0xffff, 0, high, low]
        | [0x64, 0xff9b, 0, 0, 0, 0, high, low]
        | [0x2002, high, low, ..] => Some(from(high, low)),
        _ => None,
    }
}

fn is_private_or_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            let this_network = a == 0;
            let shared_cgnat = a == 100 && (b & 0xc0) == 64;
            let ietf_protocol = a == 192 && b == 0 && c == 0;
            let benchmarking = a == 198 && (b == 18 || b == 19);
            // Class E and the broadcast address.
            let reserved = a >= 240;
            v4.is_loopback()
                || v4.is_private()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_multicast()
                || v4.is_documentation()
                || this_network
                || shared_cgnat
                || ietf_protocol
                || benchmarking
                || reserved
        }
        IpAddr::V6(v6) => {
            if let Some(v4) = embedded_ipv4(v6) {
                return is_private_or_local(IpAddr::V4(v4));
            }
            let [seg0, seg1, seg2, ..] = v6.segments();
            let local_nat64 = (seg0, seg1, seg2) == (0x64, 0xff9b, 1);
            // Teredo and other protocol assignments, then documentation.
            let ietf_protocol = seg0 == 0x2001 && seg1 < 0x200;
            let documentation = seg0 == 0x2001 && seg1 == 0xdb8;
            let site_local = (seg0 & 0xffc0) == 0xfec0;
            let unique_local = (seg0 & 0xfe00) == 0xfc00;
            let link_local = (seg0 & 0xffc0) == 0xfe80;
            v6.is_multicast()
                || local_nat64
                || ietf_protocol
                || documentation
                || site_local
                || unique_local
                || link_local
        }
    }
}

async fn connect_allowed(host: &str, port: u16) -> Result<TcpStream, StatusCode> {
    if let Ok(ip) = host.parse::<IpAddr>() {
        // The host explicitly allowlisted this literal IP address.
        return timeout(CONNECT_TIMEOUT, TcpStream::connect((ip, port)))
            .await
            .ok()
            .and_then(Result::ok)
            .ok_or(StatusCode::BAD_GATEWAY);
    }
    let resolved = timeout(CONNECT_TIMEOUT, lookup_host((host, port)))
        .await
        .ok()
        .and_then(Result::ok)
        .ok_or(StatusCode::BAD_GATEWAY)?;
    let addrs: Vec<_> = resolved.collect();
    if addrs.is_empty() {
        return Err(StatusCode::BAD_GATEWAY);
    }
    if addrs.iter().any(|addr| is_private_or_local(addr.ip())) {
        return Err(StatusCode::FORBIDDEN);
    }
    for addr in addrs {
        if let Ok(Ok(stream)) = timeout(CONNECT_TIMEOUT, TcpStream::connect(addr)).await {
            return Ok(stream);
        }
    }
    Err(StatusCode::BAD_GATEWAY)
}

/// Notes when data arrives, so that a tunnel ends for silence rather than for age.
struct Watched<'a, R> {
    reader: R,
    active: &'a AtomicBool,
}

impl<R: AsyncRead + Unpin> AsyncRead for Watched<'_, R> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.reader).poll_read(context, buffer);
        if buffer.filled().len() > before {
            self.active.store(true, Ordering::Relaxed);
        }
        result
    }
}

fn watched<S: AsyncRead + AsyncWrite>(
    stream: S,
    active: &AtomicBool,
) -> impl AsyncRead + AsyncWrite + Unpin {
    let (reader, writer) = split(stream);
    join(Watched { reader, active }, writer)
}

/// Carry a tunnel until both sides finish or neither sends anything for `idle`. One quiet side is
/// normal while the other sends a long upload or response.
async fn tunnel_streams(
    client: impl AsyncRead + AsyncWrite,
    server: impl AsyncRead + AsyncWrite,
    idle: Duration,
) {
    let active = AtomicBool::new(false);
    let mut client = watched(client, &active);
    let mut server = watched(server, &active);
    let mut copy = std::pin::pin!(copy_bidirectional(&mut client, &mut server));
    while timeout(idle, &mut copy).await.is_err() {
        if !active.swap(false, Ordering::Relaxed) {
            break;
        }
    }
}

async fn forward(
    mut request: Request<Incoming>,
    hosts: &[String],
    slot: Arc<tokio::sync::OwnedSemaphorePermit>,
) -> Response<Body> {
    let uri = request.uri().clone();
    let tunnel = request.method() == Method::CONNECT;
    if !allowed(&uri, hosts)
        || (!tunnel && uri.scheme_str() != Some("http"))
        || (tunnel && uri.port_u16().is_none())
    {
        return status(StatusCode::FORBIDDEN);
    }
    let authority = uri.authority().expect("checked authority");
    let host = authority.host().trim_matches(['[', ']']);
    let port = authority.port_u16().unwrap_or(80);
    let stream = match connect_allowed(host, port).await {
        Ok(stream) => stream,
        Err(code) => return status(code),
    };
    if tunnel {
        let upgraded = hyper::upgrade::on(&mut request);
        tokio::spawn(async move {
            let _slot = slot;
            if let Ok(Ok(client)) = timeout(CONNECT_TIMEOUT, upgraded).await {
                tunnel_streams(TokioIo::new(client), stream, TUNNEL_TIMEOUT).await;
            }
        });
        return status(StatusCode::OK);
    }
    let Ok(host_header) = authority.as_str().parse() else {
        return status(StatusCode::BAD_REQUEST);
    };
    let Ok(path) = uri.path_and_query().map_or("/", |p| p.as_str()).parse() else {
        return status(StatusCode::BAD_REQUEST);
    };
    *request.uri_mut() = path;
    let headers = request.headers_mut();
    for name in [PROXY_AUTHORIZATION, CONNECTION, UPGRADE] {
        headers.remove(name);
    }
    headers.remove("proxy-connection");
    headers.insert(HOST, host_header);
    let Ok((mut sender, connection)) =
        hyper::client::conn::http1::handshake(TokioIo::new(stream)).await
    else {
        return status(StatusCode::BAD_GATEWAY);
    };
    tokio::spawn(connection);
    match timeout(REQUEST_TIMEOUT, sender.send_request(request)).await {
        Ok(Ok(response)) => response.map(BodyExt::boxed),
        _ => status(StatusCode::BAD_GATEWAY),
    }
}

impl Proxy {
    pub fn start(hosts: &[String]) -> Result<Self, Error> {
        if hosts.is_empty() || !hosts.iter().all(|h| valid_host(h)) {
            return Err(Error::InvalidPath);
        }
        let runtime = Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .map_err(Error::Io)?;
        let listener = runtime
            .block_on(TcpListener::bind(("127.0.0.1", 0)))
            .map_err(Error::Io)?;
        let url = format!("http://{}", listener.local_addr().map_err(Error::Io)?);
        let hosts = Arc::new(hosts.to_vec());
        runtime.spawn(async move {
            let slots = Arc::new(Semaphore::new(64));
            loop {
                // A client that resets early fails its own accept, not the ones after it.
                let Ok((socket, _)) = listener.accept().await else {
                    tokio::time::sleep(ACCEPT_RETRY).await;
                    continue;
                };
                let Ok(slot) = slots.clone().try_acquire_owned() else {
                    continue;
                };
                let hosts = hosts.clone();
                tokio::spawn(async move {
                    let slot = Arc::new(slot);
                    let handler = service_fn(move |req| {
                        let hosts = hosts.clone();
                        let slot = slot.clone();
                        async move { Ok::<_, Infallible>(forward(req, &hosts, slot).await) }
                    });
                    let _ = hyper::server::conn::http1::Builder::new()
                        .keep_alive(false)
                        .timer(hyper_util::rt::TokioTimer::new())
                        .header_read_timeout(Duration::from_secs(10))
                        .serve_connection(TokioIo::new(socket), handler)
                        .with_upgrades()
                        .await;
                });
            }
        });
        Ok(Self {
            url,
            _runtime: runtime,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn matching_is_exact_and_ignores_port() {
        let names = vec!["model.example".into()];
        for uri in ["http://model.example:123/", "MODEL.example:443"] {
            assert!(allowed(&uri.parse().unwrap(), &names));
        }
        for uri in [
            "http://model.example.attacker/",
            "http://elsewhere/",
            "http://x@model.example/",
        ] {
            assert!(!allowed(&uri.parse().unwrap(), &names));
        }
        for bad in ["*", "model.*", "http://model", "", "x/y", "host:80"] {
            assert!(!valid_host(bad));
        }
        assert!(valid_host("127.0.0.1"));
        assert!(valid_host("::1"));
        assert!(allowed(
            &"http://[::1]:8080/".parse().unwrap(),
            &["::1".into()]
        ));
    }

    #[test]
    fn explicit_ports_are_valid_and_nonzero() {
        let names = ["model.example".into()];
        for suffix in ["", ":1", ":80", ":65535"] {
            let uri = format!("http://model.example{suffix}/").parse().unwrap();
            assert!(allowed(&uri, &names), "{uri}");
        }
        for suffix in [":", ":0", ":65536", ":invalid", ":+80"] {
            if let Ok(uri) = format!("http://model.example{suffix}/").parse::<Uri>() {
                assert!(!allowed(&uri, &names), "{uri}");
            }
        }
    }

    #[test]
    fn dns_rebinding_filter_blocks_private_loopback_link_local_and_v4_mapped_ips() {
        for blocked in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "0.1.2.3",
            "100.64.0.1",
            "100.127.255.254",
            "192.0.0.1",
            "198.18.0.1",
            "198.19.255.254",
            "::1",
            "fe80::1",
            "fc00::1",
            "fd12:3456:789a::1",
            "::ffff:127.0.0.1",
            "::ffff:169.254.169.254",
            "::ffff:100.64.0.1",
            "240.0.0.1",
            "::127.0.0.1",
            "::ffff:0:127.0.0.1",
            "64:ff9b::7f00:1",
            "64:ff9b::a9fe:a9fe",
            "64:ff9b:1::1",
            "2002:7f00:1::1",
            "2002:c0a8:101::1",
            "2001::1",
            "2001:db8::1",
            "fec0::1",
        ] {
            let ip: IpAddr = blocked.parse().unwrap();
            assert!(is_private_or_local(ip), "expected blocked: {blocked}");
        }
        for public in [
            "93.184.216.34",
            "1.1.1.1",
            "100.63.255.255",
            "100.128.0.1",
            "2606:2800:220:1:248:1893:25c8:1946",
            "2001:4860:4860::8888",
            // NAT64 and 6to4 forms of a public address stay reachable on IPv6-only networks.
            "64:ff9b::101:101",
            "2002:101:101::1",
        ] {
            let ip: IpAddr = public.parse().unwrap();
            assert!(!is_private_or_local(ip), "expected public: {public}");
        }
    }

    #[test]
    fn proxy_start_rejects_empty_and_invalid_host_lists() {
        assert!(matches!(Proxy::start(&[]), Err(Error::InvalidPath)));
        assert!(matches!(
            Proxy::start(&["*.example.test".into()]),
            Err(Error::InvalidPath)
        ));
        assert!(matches!(
            Proxy::start(&["model.example:443".into()]),
            Err(Error::InvalidPath)
        ));
    }

    /// Both outer ends of a tunnel and the task that carries it.
    fn tunnelled(
        idle: Duration,
    ) -> (
        tokio::io::DuplexStream,
        tokio::io::DuplexStream,
        tokio::task::JoinHandle<()>,
    ) {
        let (client, near) = tokio::io::duplex(64);
        let (far, server) = tokio::io::duplex(64);
        let task = tokio::spawn(tunnel_streams(near, far, idle));
        (client, server, task)
    }

    fn block_on(test: impl Future<Output = ()>) {
        let limit = Duration::from_secs(10);
        let runtime = Builder::new_multi_thread().enable_all().build().unwrap();
        runtime
            .block_on(async { timeout(limit, test).await })
            .expect("the tunnel test finished in time");
    }

    #[test]
    fn a_tunnel_outlives_its_idle_limit_while_one_side_sends() {
        const IDLE: Duration = Duration::from_millis(200);
        block_on(async {
            let (mut client, mut server, task) = tunnelled(IDLE);
            for _ in 0..12 {
                server.write_all(b"x").await.unwrap();
                client.read_exact(&mut [0]).await.unwrap();
                tokio::time::sleep(IDLE / 4).await;
            }
            // The quiet side can still finish its own request and be answered.
            client.write_all(b"bye").await.unwrap();
            client.shutdown().await.unwrap();
            let mut end = String::new();
            server.read_to_string(&mut end).await.unwrap();
            assert_eq!(end, "bye");
            drop(server);
            task.await.unwrap();
        });
    }

    #[test]
    fn a_silent_tunnel_is_closed() {
        block_on(async {
            let (mut client, mut server, task) = tunnelled(Duration::from_millis(100));
            assert_eq!(client.read(&mut [0]).await.unwrap(), 0);
            assert_eq!(server.read(&mut [0]).await.unwrap(), 0);
            task.await.unwrap();
        });
    }

    #[test]
    fn proxy_enforces_exact_host_allowlist_and_strips_proxy_auth() {
        use std::io::{Read, Write};
        use std::net::{TcpListener as StdListener, TcpStream as StdStream};

        let upstream = StdListener::bind("127.0.0.1:0").unwrap();
        let upstream_addr = upstream.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut conn, _) = upstream.accept().unwrap();
            let mut buf = [0_u8; 1024];
            let n = conn.read(&mut buf).unwrap();
            let req = String::from_utf8_lossy(&buf[..n]).into_owned();
            conn.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .unwrap();
            req
        });

        let proxy = Proxy::start(&["127.0.0.1".into()]).unwrap();
        let proxy_addr = proxy.url.strip_prefix("http://").unwrap();

        let send = |raw: &str| -> String {
            let mut stream = StdStream::connect(proxy_addr).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(5)))
                .unwrap();
            stream.write_all(raw.as_bytes()).unwrap();
            let mut resp = String::new();
            let _ = stream.read_to_string(&mut resp);
            resp
        };

        // Disallowed host, userinfo smuggling, non-http scheme, and CONNECT without port fail closed.
        for req in [
            "GET http://disallowed.example/ HTTP/1.1\r\nHost: disallowed.example\r\n\r\n",
            "GET http://user@127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET https://127.0.0.1/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "CONNECT disallowed.example:443 HTTP/1.1\r\nHost: disallowed.example:443\r\n\r\n",
            "GET http://127.0.0.1:0/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "GET http://127.0.0.1:65536/ HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "CONNECT 127.0.0.1:0 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
            "CONNECT 127.0.0.1 HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
        ] {
            let resp = send(req);
            assert!(
                resp.starts_with("HTTP/1.1 403 "),
                "expected 403 for {req:?}, got {resp:?}"
            );
        }

        // Allowed loopback host succeeds and strips Proxy-Authorization.
        let allowed_req = format!(
            "GET http://{upstream_addr}/ping HTTP/1.1\r\nHost: spoofed.example\r\nProxy-Authorization: Basic secret\r\n\r\n"
        );
        let resp = send(&allowed_req);
        assert!(resp.starts_with("HTTP/1.1 200 "), "got {resp:?}");
        assert!(resp.ends_with("ok"), "got {resp:?}");

        let upstream_seen = server.join().unwrap();
        let lower = upstream_seen.to_ascii_lowercase();
        assert!(!lower.contains("proxy-authorization"), "{upstream_seen}");
        assert!(!lower.contains("spoofed.example"), "{upstream_seen}");
        assert!(
            lower.contains(&format!("host: {upstream_addr}")),
            "{upstream_seen}"
        );
    }
}
