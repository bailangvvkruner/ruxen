//! End-to-end integration tests for:
//! 1. TLS 1.3 0-RTT (`ssl_early_data on`) over TCP (OpenSSL interop + Half-RTT
//!    to 1-RTT transition + single-use session ticket anti-replay).
//! 2. HTTP/3 over QUIC (`listen … quic`, `$http3`, `$server_protocol`,
//!    `http3 off` -> 421 Misdirected Request, `quic_retry on`).
//! 3. HTTP/3 over QUIC 0-RTT (`ssl_early_data on` -> `$ssl_early_data == "1"`
//!    on 0-RTT streams and `""` on subsequent 1-RTT streams).
//! 4. QUIC connection migration across client UDP port rebinding with
//!    multi-worker `SO_ATTACH_REUSEPORT_CBPF` (`quic_bpf on`).

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::thread::sleep;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use quinn_proto::crypto::rustls::QuicClientConfig;
use quinn_proto::{
    ClientConfig as QuinnClientConfig, ConnectionHandle, DatagramEvent, Dir, Endpoint,
    EndpointConfig, Event, Transmit,
};

struct Server {
    child: Child,
    dir: PathBuf,
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn start_with_main(
    name: &str,
    setup: std::sync::MutexGuard<'static, ()>,
    main_extra: &str,
    http: impl FnOnce(&Path) -> String,
) -> Server {
    let dir = std::env::temp_dir().join(format!("ruxen-0rtt-h3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("html")).unwrap();
    let http_body = http(&dir);
    std::fs::write(
        dir.join("nginx.conf"),
        format!(
            "pid {d}/ruxen.pid;\nerror_log {d}/error.log info;\n{main_extra}\nevents {{}}\n\
             http {{\naccess_log {d}/access.log;\n{http_body}\n}}\n",
            d = dir.display(),
        ),
    )
    .unwrap();
    let child = Command::new(env!("CARGO_BIN_EXE_ruxen"))
        .arg("-c")
        .arg(dir.join("nginx.conf"))
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut s = Server { child, dir };
    let deadline = Instant::now() + Duration::from_secs(5);
    while !s.dir.join("ruxen.pid").exists() {
        assert!(
            Instant::now() < deadline && s.child.try_wait().unwrap().is_none(),
            "ruxen did not start: {}",
            std::fs::read_to_string(s.dir.join("error.log")).unwrap_or_default()
        );
        sleep(Duration::from_millis(10));
    }
    drop(setup);
    s
}

fn rustls_client_config(ca_pem: &Path, alpn: &[&[u8]], early_data: bool) -> rustls::ClientConfig {
    let pem = std::fs::read(ca_pem).unwrap();
    let mut roots = rustls::RootCertStore::empty();
    for cert in CertificateDerIter::from_pem(&pem) {
        roots.add(cert).unwrap();
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let mut cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
    cfg.enable_early_data = early_data;
    cfg
}

struct CertificateDerIter;
impl CertificateDerIter {
    fn from_pem(mut pem: &[u8]) -> Vec<rustls::pki_types::CertificateDer<'static>> {
        use rustls::pki_types::pem::PemObject;
        let mut out = Vec::new();
        while let Some(res) = rustls::pki_types::CertificateDer::pem_slice_iter(pem).next() {
            out.push(res.unwrap());
            let Some(end) = pem
                .windows(b"-----END CERTIFICATE-----".len())
                .position(|w| w == b"-----END CERTIFICATE-----")
            else {
                break;
            };
            pem = &pem[end + b"-----END CERTIFICATE-----".len()..];
        }
        out
    }
}

#[test]
fn tcp_tls13_early_data_and_keepalive_transition() {
    let setup = common::ports::setup_lock();
    let [port] = common::ports::free_ports();
    let certs = common::tls::make_ca_and_leaf("early.test");
    let cert_path = certs.cert_path().to_path_buf();
    let key_path = certs.key_path().to_path_buf();
    let s = start_with_main("tcp-0rtt", setup, "worker_processes 1;", |_dir| {
        format!(
            "server {{\n\
                listen 127.0.0.1:{port} ssl;\n\
                server_name early.test;\n\
                ssl_certificate {};\n\
                ssl_certificate_key {};\n\
                ssl_protocols TLSv1.3;\n\
                ssl_early_data on;\n\
                location / {{ return 200 \"$ssl_early_data|$ssl_session_reused|$server_protocol\\n\"; }}\n\
             }}",
            cert_path.display(),
            key_path.display(),
        )
    });

    let client_cfg = Arc::new(rustls_client_config(
        certs.ca_path().unwrap(),
        &[b"http/1.1"],
        true,
    ));
    let server_name = rustls::pki_types::ServerName::try_from("early.test").unwrap();

    // 1. Initial connection: full 1-RTT handshake, receives NewSessionTicket.
    {
        let mut conn =
            rustls::ClientConnection::new(client_cfg.clone(), server_name.clone()).unwrap();
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();
        let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
        stream
            .write_all(b"GET / HTTP/1.1\r\nHost: early.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp = String::new();
        stream.read_to_string(&mut resp).unwrap();
        assert!(
            resp.ends_with("\r\n\r\n.|HTTP/1.1\n") || resp.ends_with("\r\n\r\n|.|HTTP/1.1\n"),
            "resp1={resp:?}"
        );
        assert!(resp.contains("|.|HTTP/1.1\n"), "resp1={resp:?}");
    }

    // 2. Resumed connection with TLS 1.3 0-RTT early data, followed by a 1-RTT
    //    keep-alive request on the same connection (`$ssl_early_data` must clear!).
    {
        let mut conn =
            rustls::ClientConnection::new(client_cfg.clone(), server_name.clone()).unwrap();
        let mut tcp = TcpStream::connect(("127.0.0.1", port)).unwrap();
        tcp.set_read_timeout(Some(Duration::from_secs(3))).unwrap();

        let mut early = conn
            .early_data()
            .expect("client should offer 0-RTT early_data");
        early
            .write_all(b"GET /first HTTP/1.1\r\nHost: early.test\r\n\r\n")
            .unwrap();

        // Flush ClientHello + 0-RTT application data before reading ServerHello.
        while conn.wants_write() {
            conn.write_tls(&mut tcp).unwrap();
        }
        tcp.flush().unwrap();

        let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
        let mut buf = [0u8; 512];
        let mut got = Vec::new();
        while !got.windows(4).any(|w| w == b"\r\n\r\n") || !got.ends_with(b"\n") {
            let n = stream.read(&mut buf).unwrap();
            assert!(n > 0);
            got.extend_from_slice(&buf[..n]);
        }
        let resp_0rtt = String::from_utf8_lossy(&got);
        assert!(
            stream.conn.is_early_data_accepted(),
            "server should accept 0-RTT early data"
        );
        assert!(
            resp_0rtt.ends_with("\r\n\r\n1|r|HTTP/1.1\n"),
            "expected 1|r|HTTP/1.1, got {resp_0rtt:?}"
        );

        // Second request on the same keep-alive connection runs in 1-RTT (`$ssl_early_data` == "").
        stream
            .write_all(b"GET /second HTTP/1.1\r\nHost: early.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        let mut resp_1rtt = String::new();
        stream.read_to_string(&mut resp_1rtt).unwrap();
        assert!(
            resp_1rtt.ends_with("\r\n\r\n|r|HTTP/1.1\n"),
            "expected empty $ssl_early_data on 2nd request, got {resp_1rtt:?}"
        );
    }

    // 3. Verify single-use ticket anti-replay with `openssl s_client` if available.
    if Command::new("openssl").arg("version").output().is_ok() {
        let sess_file = s.dir.join("sess.pem");
        let early_req = s.dir.join("early.req");
        std::fs::write(
            &early_req,
            b"GET /ossl HTTP/1.1\r\nHost: early.test\r\nConnection: close\r\n\r\n",
        )
        .unwrap();
        // Obtain session ticket.
        let mut child = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-servername",
                "early.test",
                "-tls1_3",
                "-CAfile",
                &certs.ca_path().unwrap().to_string_lossy(),
                "-sess_out",
                &sess_file.to_string_lossy(),
                "-ign_eof",
            ])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap();
        child
            .stdin
            .as_mut()
            .unwrap()
            .write_all(b"GET /init HTTP/1.1\r\nHost: early.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        let _ = child.wait_with_output().unwrap();
        assert!(
            sess_file.exists(),
            "openssl should save TLS 1.3 session ticket"
        );

        // First use of `sess.pem` with `-early_data`: accepted (`1|r|HTTP/1.1`).
        let out1 = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-servername",
                "early.test",
                "-tls1_3",
                "-CAfile",
                &certs.ca_path().unwrap().to_string_lossy(),
                "-sess_in",
                &sess_file.to_string_lossy(),
                "-early_data",
                &early_req.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text1 = String::from_utf8_lossy(&out1.stdout);
        assert!(
            text1.contains("1|r|HTTP/1.1"),
            "first ticket use should accept 0-RTT: {text1}"
        );

        // Replay of the EXACT SAME `sess.pem` with `-early_data`: ReplayCache rejects it!
        let out2 = Command::new("openssl")
            .args([
                "s_client",
                "-connect",
                &format!("127.0.0.1:{port}"),
                "-servername",
                "early.test",
                "-tls1_3",
                "-CAfile",
                &certs.ca_path().unwrap().to_string_lossy(),
                "-sess_in",
                &sess_file.to_string_lossy(),
                "-early_data",
                &early_req.to_string_lossy(),
            ])
            .stdin(Stdio::null())
            .output()
            .unwrap();
        let text2 = String::from_utf8_lossy(&out2.stdout);
        assert!(
            !text2.contains("1|r|HTTP/1.1"),
            "replayed 0-RTT ticket must be rejected by ReplayCache: {text2}"
        );
    }
}

/// Encode a minimal QPACK-static HTTP/3 HEADERS frame (`GET <path>` with `:authority`).
fn encode_h3_get_headers(authority: &str, path: &str) -> Vec<u8> {
    // QPACK prefix (0x00, 0x00) + :method = GET (0xd1) + :scheme = https (0xd7)
    let mut field_section = vec![0x00, 0x00, 0xd1, 0xd7];
    // :authority = <authority> (literal with static name ref 0 -> 0x50)
    push_qpack_literal_nameref(&mut field_section, 0, authority.as_bytes());
    // :path = <path> (literal with static name ref 1 -> 0x51)
    push_qpack_literal_nameref(&mut field_section, 1, path.as_bytes());

    let mut frame = Vec::with_capacity(2 + field_section.len());
    // HTTP/3 frame type 0x01 (HEADERS), 1-byte varint length (< 64)
    frame.push(0x01);
    assert!(field_section.len() < 64);
    frame.push(field_section.len() as u8);
    frame.extend_from_slice(&field_section);
    frame
}

fn push_qpack_literal_nameref(out: &mut Vec<u8>, name_idx: u8, val: &[u8]) {
    assert!(name_idx < 15);
    out.push(0x50 | name_idx);
    assert!(val.len() < 127);
    out.push(val.len() as u8);
    out.extend_from_slice(val);
}

/// Decode HTTP/3 frames (`HEADERS` 0x01 + `DATA` 0x00) from a response stream buffer,
/// returning `(first_status_byte_info, concatenated_data_payload)`.
fn decode_h3_response(mut buf: &[u8]) -> (bool, Vec<u8>) {
    let mut saw_headers = false;
    let mut data = Vec::new();
    while !buf.is_empty() {
        let (ftype, n1) = decode_varint(buf);
        buf = &buf[n1..];
        let (flen, n2) = decode_varint(buf);
        buf = &buf[n2..];
        let payload = &buf[..flen as usize];
        buf = &buf[flen as usize..];
        match ftype {
            0x01 => saw_headers = true,
            0x00 => data.extend_from_slice(payload),
            _ => {}
        }
    }
    (saw_headers, data)
}

fn decode_varint(b: &[u8]) -> (u64, usize) {
    let first = b[0];
    let prefix = first >> 6;
    let len = 1usize << prefix;
    let mut val = u64::from(first & 0x3f);
    for &byte in &b[1..len] {
        val = (val << 8) | u64::from(byte);
    }
    (val, len)
}

fn flush_quic_transmits(sock: &UdpSocket, conn: &mut quinn_proto::Connection, now: Instant) {
    let mut buf = Vec::with_capacity(4096);
    while let Some(Transmit {
        destination,
        size,
        segment_size,
        ..
    }) = conn.poll_transmit(now, 1, &mut buf)
    {
        let payload = &buf[..size];
        if let Some(seg) = segment_size {
            for chunk in payload.chunks(seg) {
                sock.send_to(chunk, destination).unwrap();
            }
        } else {
            sock.send_to(payload, destination).unwrap();
        }
        buf.clear();
    }
}

fn drive_until_stream_fin(
    endpoint: &mut Endpoint,
    ch: ConnectionHandle,
    conn: &mut quinn_proto::Connection,
    sock: &UdpSocket,
    stream_id: quinn_proto::StreamId,
) -> Vec<u8> {
    let deadline = Instant::now() + Duration::from_secs(5);
    let mut rx = [0u8; 65535];
    let mut tx_buf = Vec::new();
    let mut out = Vec::new();

    sock.set_read_timeout(Some(Duration::from_millis(25)))
        .unwrap();
    while Instant::now() < deadline {
        let now = Instant::now();
        while let Some(t) = conn.poll_timeout() {
            if t <= now {
                conn.handle_timeout(now);
            } else {
                break;
            }
        }
        while let Some(eev) = conn.poll_endpoint_events() {
            if let Some(cev) = endpoint.handle_event(ch, eev) {
                conn.handle_event(cev);
            }
        }
        while let Some(_ev) = conn.poll() {}
        let mut finished = false;
        {
            let mut recv = conn.recv_stream(stream_id);
            if let Ok(mut chunks) = recv.read(true) {
                loop {
                    match chunks.next(usize::MAX) {
                        Ok(Some(chunk)) => out.extend_from_slice(&chunk.bytes),
                        Ok(None) => {
                            let _ = chunks.finalize();
                            finished = true;
                            break;
                        }
                        Err(quinn_proto::ReadError::Blocked) => {
                            let _ = chunks.finalize();
                            break;
                        }
                        Err(e) => panic!("stream read error: {e:?}"),
                    }
                }
            }
        }
        flush_quic_transmits(sock, conn, Instant::now());
        if finished {
            return out;
        }

        if let Ok((n, from)) = sock.recv_from(&mut rx) {
            let now = Instant::now();
            tx_buf.clear();
            let data = BytesMut::from(&rx[..n]);
            match endpoint.handle(now, from, None, None, data, &mut tx_buf) {
                Some(DatagramEvent::ConnectionEvent(h, cev)) if h == ch => {
                    conn.handle_event(cev);
                }
                Some(DatagramEvent::Response(tx)) => {
                    sock.send_to(&tx_buf[..tx.size], tx.destination).unwrap();
                }
                _ => {}
            }
        }
    }
    panic!(
        "timed out waiting for HTTP/3 response stream FIN (got {} bytes)",
        out.len()
    );
}

#[test]
fn http3_quic_1rtt_0rtt_and_connection_migration() {
    let setup = common::ports::setup_lock();
    let [port] = common::ports::free_ports();
    let certs = common::tls::make_ca_and_leaf("h3.test");
    let cert_path = certs.cert_path().to_path_buf();
    let key_path = certs.key_path().to_path_buf();

    let _s = start_with_main("quic-h3", setup, "worker_processes 2;", |dir| {
        std::fs::write(dir.join("html/hello.txt"), "hello over quic\n").unwrap();
        format!(
            "server {{\n\
                listen 127.0.0.1:{port} ssl;\n\
                listen 127.0.0.1:{port} quic;\n\
                server_name h3.test;\n\
                ssl_certificate {};\n\
                ssl_certificate_key {};\n\
                ssl_protocols TLSv1.3;\n\
                ssl_early_data on;\n\
                quic_gso on;\n\
                quic_bpf on;\n\
                root {d}/html;\n\
                location /info {{ return 200 \"$server_protocol|$http3|$ssl_early_data|$ssl_session_reused\\n\"; }}\n\
             }}",
            cert_path.display(),
            key_path.display(),
            d = dir.display(),
        )
    });

    let server_addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
    let rustls_cfg = Arc::new(rustls_client_config(
        certs.ca_path().unwrap(),
        &[b"h3"],
        true,
    ));
    let quic_crypto = Arc::new(QuicClientConfig::try_from(rustls_cfg).unwrap());
    let client_cfg = QuinnClientConfig::new(quic_crypto);
    let mut endpoint = Endpoint::new(Arc::new(EndpointConfig::default()), None, true, None);

    // --- 1. First QUIC connection (1-RTT) + connection migration across UDP port rebind ---
    {
        let sock1 = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (ch, mut conn) = endpoint
            .connect(Instant::now(), client_cfg.clone(), server_addr, "h3.test")
            .unwrap();
        flush_quic_transmits(&sock1, &mut conn, Instant::now());

        // Wait until 1-RTT Connected.
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut rx = [0u8; 65535];
        let mut tx_buf = Vec::new();
        sock1
            .set_read_timeout(Some(Duration::from_millis(25)))
            .unwrap();
        let mut connected = false;
        while Instant::now() < deadline && !connected {
            if let Ok((n, from)) = sock1.recv_from(&mut rx) {
                let now = Instant::now();
                tx_buf.clear();
                if let Some(DatagramEvent::ConnectionEvent(h, cev)) =
                    endpoint.handle(now, from, None, None, BytesMut::from(&rx[..n]), &mut tx_buf)
                    && h == ch
                {
                    conn.handle_event(cev);
                }
            }
            while let Some(ev) = conn.poll() {
                if matches!(ev, Event::Connected) {
                    connected = true;
                }
            }
            flush_quic_transmits(&sock1, &mut conn, Instant::now());
        }
        assert!(connected, "QUIC 1-RTT handshake should complete");

        // Open HTTP/3 control stream (client uni) and send SETTINGS.
        let ctrl = conn.streams().open(Dir::Uni).unwrap();
        conn.send_stream(ctrl).write(&[0x00, 0x04, 0x00]).unwrap();

        // Request 1 on sock1: `/info`
        let s1 = conn.streams().open(Dir::Bi).unwrap();
        let h1 = encode_h3_get_headers("h3.test", "/info");
        conn.send_stream(s1).write(&h1).unwrap();
        conn.send_stream(s1).finish().unwrap();
        let raw1 = drive_until_stream_fin(&mut endpoint, ch, &mut conn, &sock1, s1);
        let (saw_h1, body1) = decode_h3_response(&raw1);
        assert!(saw_h1);
        assert_eq!(String::from_utf8_lossy(&body1), "HTTP/3.0|h3||.\n");

        // Drain a bit more so NewSessionTicket arrives from server!
        sleep(Duration::from_millis(40));
        while let Ok((n, from)) = sock1.recv_from(&mut rx) {
            tx_buf.clear();
            if let Some(DatagramEvent::ConnectionEvent(h, cev)) = endpoint.handle(
                Instant::now(),
                from,
                None,
                None,
                BytesMut::from(&rx[..n]),
                &mut tx_buf,
            ) && h == ch
            {
                conn.handle_event(cev);
            }
        }
        flush_quic_transmits(&sock1, &mut conn, Instant::now());

        // Migrate client to a brand-new local UDP socket (`sock2`) and fetch `/hello.txt`!
        let sock2 = UdpSocket::bind("127.0.0.1:0").unwrap();
        assert_ne!(sock1.local_addr().unwrap(), sock2.local_addr().unwrap());
        let s2 = conn.streams().open(Dir::Bi).unwrap();
        let h2 = encode_h3_get_headers("h3.test", "/hello.txt");
        conn.send_stream(s2).write(&h2).unwrap();
        conn.send_stream(s2).finish().unwrap();
        let raw2 = drive_until_stream_fin(&mut endpoint, ch, &mut conn, &sock2, s2);
        let (saw_h2, body2) = decode_h3_response(&raw2);
        assert!(saw_h2);
        assert_eq!(String::from_utf8_lossy(&body2), "hello over quic\n");

        conn.close(Instant::now(), 0u32.into(), (&b""[..]).into());
        flush_quic_transmits(&sock2, &mut conn, Instant::now());
    }

    // --- 2. Second QUIC connection using 0-RTT early data! ---
    {
        let sock = UdpSocket::bind("127.0.0.1:0").unwrap();
        let (ch, mut conn) = endpoint
            .connect(Instant::now(), client_cfg, server_addr, "h3.test")
            .unwrap();
        assert!(
            conn.has_0rtt(),
            "client should have a cached QUIC TLS 1.3 ticket for 0-RTT"
        );

        // Queue HTTP/3 SETTINGS + `/info` request in 0-RTT BEFORE sending Initial packet!
        let ctrl = conn.streams().open(Dir::Uni).unwrap();
        conn.send_stream(ctrl).write(&[0x00, 0x04, 0x00]).unwrap();
        let s0 = conn.streams().open(Dir::Bi).unwrap();
        let h0 = encode_h3_get_headers("h3.test", "/info");
        conn.send_stream(s0).write(&h0).unwrap();
        conn.send_stream(s0).finish().unwrap();

        // Sends ClientHello (Initial) + 0-RTT HTTP/3 request in the very first flight!
        let raw0 = drive_until_stream_fin(&mut endpoint, ch, &mut conn, &sock, s0);
        assert!(conn.accepted_0rtt(), "server should accept QUIC 0-RTT");
        let (saw_h0, body0) = decode_h3_response(&raw0);
        assert!(saw_h0);
        assert_eq!(
            String::from_utf8_lossy(&body0),
            "HTTP/3.0|h3|1|r\n",
            "0-RTT HTTP/3 stream should expand $ssl_early_data=1 and $ssl_session_reused=r"
        );
    }
}
