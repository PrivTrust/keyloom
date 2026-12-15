#![cfg(not(target_arch = "wasm32"))]
use keyloom_sdk::*;
use serde_json::{json, Value};
use std::{
    io::{Read, Write},
    net::TcpListener,
    time::Duration,
};
fn fixture(name: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(format!("../fixtures/{name}")).unwrap()).unwrap()
}
fn read_headers(stream: &mut std::net::TcpStream) {
    let mut header = Vec::new();
    let mut b = [0; 1024];
    while !header.windows(4).any(|v| v == b"\r\n\r\n") {
        let n = stream.read(&mut b).unwrap();
        assert!(n > 0);
        header.extend_from_slice(&b[..n]);
        assert!(header.len() <= 16384);
    }
}
#[test]
fn size_aad_and_metadata() {
    let c = &fixture("local-aes-v1.json")["cases"][0];
    let key = &c["key"];
    let exchange = &c["exchange"];
    let doc = vec![120; MAX_OBJECT_BYTES];
    let p = encrypt_local(key, exchange, &doc, b"invoice:123").unwrap();
    assert_eq!(
        &*decrypt_local(key, exchange, &p, b"invoice:123").unwrap(),
        &doc
    );
    assert!(decrypt_local(key, exchange, &p, b"invoice:456").is_err());
    let other = encrypt_local(key, exchange, b"other record", b"invoice:456").unwrap();
    let client = Client::new(
        "http://localhost",
        "fixture".into(),
        Options {
            unix_socket: Some("/tmp/keyloom-unexpected-review-socket".into()),
            ..Options::default()
        },
    )
    .unwrap();
    assert!(matches!(
        client.decrypt_document(key, &other, b"invoice:123"),
        Err(Error::Protocol)
    ));
    let mut old = key.clone();
    let mut new = exchange.clone();
    old["encryption_parameters"]["label"] = json!("old");
    new["encryption_parameters"]["label"] = json!("new");
    let aad = decode64(c["packet"]["aad"].as_str().unwrap(), None).unwrap();
    assert!(decrypt_local(&old, &new, &c["packet"], &aad).is_ok());
    new["encryption_parameters"]["nonce_bytes"] = json!(16);
    assert!(decrypt_local(&old, &new, &c["packet"], &aad).is_err());
}
#[test]
fn service_codes_and_response_transport() {
    let codes = fixture("errors-v1.json")["service_codes"].clone();
    assert_eq!(json!(SERVICE_ERROR_CODES), codes);
    let expected: Vec<String> = SERVICE_ERROR_CODES
        .iter()
        .map(|v| v.to_string())
        .chain(std::iter::once("http_error".into()))
        .collect();
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let n = expected.len();
    let server = std::thread::spawn(move || {
        for code in SERVICE_ERROR_CODES
            .iter()
            .copied()
            .chain(std::iter::once("secret_token"))
        {
            let (mut stream, _) = listener.accept().unwrap();
            read_headers(&mut stream);
            let body = json!({"error":code}).to_string();
            write!(stream,"HTTP/1.1 503 Service Unavailable\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",body.len(),body).unwrap();
        }
        n
    });
    let client = Client::new(
        &format!("http://{addr}"),
        "fixture".into(),
        Options {
            allow_insecure_http: true,
            ..Options::default()
        },
    )
    .unwrap();
    for code in expected {
        assert!(matches!(client.profiles(),Err(Error::Api{status:503,code:c})if c==code));
    }
    assert_eq!(server.join().unwrap(), n);
    for slow in [false, true] {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            read_headers(&mut s);
            s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\nConnection: close\r\n\r\n{")
                .unwrap();
            if slow {
                std::thread::sleep(Duration::from_millis(750));
            }
        });
        let c = Client::new(
            &format!("http://{addr}"),
            "fixture".into(),
            Options {
                allow_insecure_http: true,
                timeout: Duration::from_millis(250),
                ..Options::default()
            },
        )
        .unwrap();
        let expected = if slow { "timeout" } else { "transport_error" };
        let result = c.profiles();
        assert!(
            matches!(&result,Err(Error::Api{status:0,code})if code==expected),
            "slow={slow}, result={result:?}"
        );
        server.join().unwrap();
    }
}

#[test]
fn tls_failures_are_distinct() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        let mut header = [0; 5];
        stream.read_exact(&mut header).unwrap();
        let mut body = vec![0; u16::from_be_bytes([header[3], header[4]]) as usize];
        stream.read_exact(&mut body).unwrap();
        stream
            .write_all(b"HTTP/1.1 400 Bad Request\r\nContent-Length: 0\r\n\r\n")
            .unwrap();
    });
    let c = Client::new(
        &format!("https://{addr}"),
        "fixture".into(),
        Options::default(),
    )
    .unwrap();
    let result = c.profiles();
    assert!(
        matches!(&result,Err(Error::Api{status:0,code})if code=="tls_failed"),
        "{result:?}"
    );
    server.join().unwrap();
}
