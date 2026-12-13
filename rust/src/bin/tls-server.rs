//! Server TLS 1.3 dengan rustls yang hanya menawarkan X25519MLKEM768.
//! Jalankan: cargo run --release --bin tls-server -- certs/server.crt certs/server.key
//! Uji: openssl s_client -connect 127.0.0.1:8443 -groups X25519MLKEM768

use std::io::{BufReader, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;

use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::{ServerConfig, ServerConnection, StreamOwned};

fn load_config(cert: &str, key: &str) -> Result<Arc<ServerConfig>, Box<dyn std::error::Error>> {
    let certs: Vec<CertificateDer<'static>> =
        rustls_pemfile::certs(&mut BufReader::new(std::fs::File::open(cert)?))
            .collect::<Result<_, _>>()?;

    let key = rustls_pemfile::private_key(&mut BufReader::new(std::fs::File::open(key)?))?
        .ok_or("tidak ada private key di file")?;

    // Provider default aws-lc-rs sudah menaruh X25519MLKEM768 paling depan.
    // Di sini dipersempit supaya hanya hybrid yang bisa dinegosiasikan.
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];

    let config = ServerConfig::builder_with_provider(Arc::new(provider))
        .with_protocol_versions(&[&rustls::version::TLS13])?
        .with_no_client_auth()
        .with_single_cert(certs, key)?;

    Ok(Arc::new(config))
}

fn handle(stream: TcpStream, config: Arc<ServerConfig>) -> Result<(), Box<dyn std::error::Error>> {
    let conn = ServerConnection::new(config)?;
    let mut tls = StreamOwned::new(conn, stream);

    let mut buf = [0u8; 2048];
    let n = tls.read(&mut buf)?; // read pertama memicu handshake

    let group = tls
        .conn
        .negotiated_key_exchange_group()
        .map(|g| format!("{:?}", g.name()))
        .unwrap_or_else(|| "none".into());
    let suite = tls
        .conn
        .negotiated_cipher_suite()
        .map(|s| format!("{:?}", s.suite()))
        .unwrap_or_else(|| "none".into());
    let version = tls
        .conn
        .protocol_version()
        .map(|v| format!("{:?}", v))
        .unwrap_or_else(|| "none".into());

    println!(
        "handshake: version={} suite={} group={} request_bytes={}",
        version, suite, group, n
    );

    let body = format!("hybrid PQ OK\ngroup={}\nsuite={}\n", group, suite);
    let response = format!(
        "HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        body.len(),
        body
    );
    tls.write_all(response.as_bytes())?;
    tls.flush()?;
    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = std::env::args().skip(1);
    let cert = args.next().unwrap_or_else(|| "certs/server.crt".into());
    let key = args.next().unwrap_or_else(|| "certs/server.key".into());
    let addr = args.next().unwrap_or_else(|| "127.0.0.1:8443".into());

    let config = load_config(&cert, &key)?;
    let listener = TcpListener::bind(&addr)?;
    println!("tls-server (hanya X25519MLKEM768) mendengarkan di https://{}", addr);

    for stream in listener.incoming() {
        match stream {
            Ok(s) => {
                if let Err(e) = handle(s, config.clone()) {
                    eprintln!("handshake gagal: {}", e);
                }
            }
            Err(e) => eprintln!("accept gagal: {}", e),
        }
    }
    Ok(())
}
