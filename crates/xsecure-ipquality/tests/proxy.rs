// SPDX-License-Identifier: GPL-2.0-or-later

//! The transport against in-process fake proxies: names must reach the proxy unresolved.

use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use xsecure_ipquality::net::http::{Limits, get};
use xsecure_ipquality::{Error, GAME_TARGETS, LiveProber, NetworkProber, ProxyUrl};

const LIMITS: Limits = Limits {
    timeout: Duration::from_secs(5),
    max_body: 8,
};

async fn head(s: &mut TcpStream) -> String {
    let mut buf = Vec::new();
    while !buf.ends_with(b"\r\n\r\n") {
        buf.push(s.read_u8().await.unwrap());
    }
    String::from_utf8(buf).unwrap()
}

/// Accept one SOCKS5 connection and reply to the tunnelled request with `reply`.
async fn socks(reply: &'static str) -> (ProxyUrl, tokio::task::JoinHandle<(String, u16, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut hello = [0u8; 3];
        s.read_exact(&mut hello).await.unwrap();
        s.write_all(&[5, 2]).await.unwrap();
        // RFC 1929: ver, ulen, "u", plen, "p@"
        let mut auth = [0u8; 6];
        s.read_exact(&mut auth).await.unwrap();
        assert_eq!(&auth, b"\x01\x01u\x02p@");
        s.write_all(&[1, 0]).await.unwrap();
        let mut req = [0u8; 5];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(&req[..4], [5, 1, 0, 3], "target must be sent as a domain name");
        let mut name = vec![0u8; usize::from(req[4])];
        s.read_exact(&mut name).await.unwrap();
        let target_port = s.read_u16().await.unwrap();
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).await.unwrap();
        let request = head(&mut s).await;
        s.write_all(reply.as_bytes()).await.unwrap();
        (String::from_utf8(name).unwrap(), target_port, request)
    });
    let proxy = format!("socks5h://u:p%40@127.0.0.1:{port}").parse().unwrap();
    (proxy, server)
}

#[tokio::test]
async fn socks5h_sends_the_name_and_reads_chunked_bodies() {
    let (proxy, server) = socks(
        "HTTP/1.1 302 Found\r\nLocation: /sorry\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n3\r\ndef\r\n0\r\n\r\n",
    )
    .await;
    // `.invalid` never resolves, so this only works if the proxy gets the name.
    let r = get(&proxy, "http://target.invalid/x?y=1", None, LIMITS).await.unwrap();
    assert_eq!((r.status, r.header("location")), (302, Some("/sorry")));
    assert_eq!((r.body.as_slice(), r.truncated), (b"abcdef".as_slice(), false));
    let (name, port, request) = server.await.unwrap();
    assert_eq!((name.as_str(), port), ("target.invalid", 80));
    assert!(request.starts_with("GET /x?y=1 HTTP/1.1\r\nHost: target.invalid\r\n"), "{request}");
}

#[tokio::test]
async fn bodies_are_capped() {
    for reply in [
        "HTTP/1.1 200 OK\r\nContent-Length: 12\r\n\r\n0123456789ab",
        "HTTP/1.1 200 OK\r\n\r\n0123456789ab",
        "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nc\r\n0123456789ab\r\n0\r\n\r\n",
    ] {
        let (proxy, _server) = socks(reply).await;
        let r = get(&proxy, "http://target.invalid/", None, LIMITS).await.unwrap();
        assert_eq!((r.body.as_slice(), r.truncated), (b"01234567".as_slice(), true), "{reply}");
    }
}

#[tokio::test]
async fn http_proxy_uses_connect_and_times_out() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server = tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let connect = head(&mut s).await;
        s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await.unwrap();
        head(&mut s).await;
        // Never answer.
        tokio::time::sleep(Duration::from_secs(30)).await;
        connect
    });
    let proxy: ProxyUrl = format!("http://127.0.0.1:{port}").parse().unwrap();
    let limits = Limits {
        timeout: Duration::from_millis(300),
        max_body: 8,
    };
    let result = get(&proxy, "http://target.invalid/", None, limits).await;
    assert!(matches!(result, Err(Error::Timeout)), "{result:?}");
    server.abort();
}

#[test]
fn proxy_urls_must_be_loopback_and_remote_dns() {
    for bad in [
        "socks5://127.0.0.1:1080",
        "socks5h://10.0.0.1:1080",
        "socks5h://proxy.example:1080",
        "socks5h://127.0.0.1",
        "nonsense",
    ] {
        assert!(bad.parse::<ProxyUrl>().is_err(), "{bad}");
    }
    let p: ProxyUrl = "socks5h://user:secret@localhost:1080".parse().unwrap();
    assert_eq!(format!("{p:?}"), "socks5h://***@127.0.0.1:1080");
    assert!("http://[::1]:8080".parse::<ProxyUrl>().is_ok());
}

/// A fake SOCKS5 server with a UDP relay that echoes, checking the target name arrives unresolved.
#[tokio::test]
async fn udp_beacons_go_through_the_relay() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let relay = tokio::net::UdpSocket::bind("127.0.0.1:0").await.unwrap();
    let relay_port = relay.local_addr().unwrap().port();
    tokio::spawn(async move {
        let (mut s, _) = listener.accept().await.unwrap();
        let mut hello = [0u8; 3];
        s.read_exact(&mut hello).await.unwrap();
        s.write_all(&[5, 0]).await.unwrap();
        let mut req = [0u8; 10];
        s.read_exact(&mut req).await.unwrap();
        assert_eq!(req[1], 3, "UDP ASSOCIATE");
        let [hi, lo] = relay_port.to_be_bytes();
        s.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, hi, lo]).await.unwrap();
        let mut buf = [0u8; 512];
        loop {
            let (n, from) = relay.recv_from(&mut buf).await.unwrap();
            assert_eq!(buf[..4], [0, 0, 0, 3]);
            let name = &buf[5..5 + usize::from(buf[4])];
            assert_eq!(name, b"gamelift-ping.eu-central-1.api.aws");
            relay.send_to(&buf[..n], from).await.unwrap();
        }
    });
    let proxy: ProxyUrl = format!("socks5h://127.0.0.1:{port}").parse().unwrap();
    let r = LiveProber.game(&proxy, &GAME_TARGETS[0], Duration::from_secs(3)).await.unwrap();
    assert_eq!((r.udp, r.sent, r.received), (true, 6, 6));

    let http: ProxyUrl = "http://127.0.0.1:9".parse().unwrap();
    let unsupported = LiveProber.game(&http, &GAME_TARGETS[0], Duration::from_secs(1)).await;
    assert!(unsupported.is_none());
}
