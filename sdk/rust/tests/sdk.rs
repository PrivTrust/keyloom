#![cfg(not(target_arch = "wasm32"))]
use keyloom_sdk::*;
use serde_json::{json, Value};
fn load(path: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}
fn unhex(value: &str) -> Vec<u8> {
    (0..value.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&value[i..i + 2], 16).unwrap())
        .collect()
}
fn cases(name: &str) -> Vec<Value> {
    load(&format!("../fixtures/{name}"))["cases"]
        .as_array()
        .unwrap()
        .clone()
}
fn st<'a>(v: &'a Value, k: &str) -> &'a str {
    v[k].as_str().unwrap()
}
#[test]
fn vectors() {
    for c in cases("digest-envelope-v1.json") {
        assert_eq!(
            signing_input(
                &c["profile"],
                st(&c, "key_id"),
                &unhex(st(&c, "digest_hex"))
            )
            .unwrap(),
            unhex(st(&c, "signing_input_hex"))
        )
    }
    for c in cases("encryption-kdf.json") {
        assert_eq!(
            &*derive_key(
                st(&c, "kdf"),
                &unhex(st(&c, "shared_secret_hex")),
                &unhex(st(&c, "salt_hex")),
                &unhex(st(&c, "info_hex"))
            )
            .unwrap(),
            unhex(st(&c, "derived_key_hex")).as_slice()
        )
    }
    for c in cases("local-aes-v1.json")
        .into_iter()
        .chain(cases("local-chacha20poly1305-v1.json"))
    {
        let (key, exchange, packet) = (&c["key"], &c["exchange"], &c["packet"]);
        assert_eq!(
            encryption_header(key, packet).unwrap(),
            unhex(st(&c, "header_hex"))
        );
        assert_eq!(
            &*decrypt_local(
                key,
                exchange,
                packet,
                &decode64(st(packet, "aad"), None).unwrap()
            )
            .unwrap(),
            &unhex(st(&c, "plaintext_hex"))
        );
        let generated = encrypt_local(key, exchange, b"private", b"context").unwrap();
        assert_eq!(
            &*decrypt_local(key, exchange, &generated, b"context").unwrap(),
            b"private"
        );
        let empty = encrypt_local(key, exchange, b"", b"").unwrap();
        assert_eq!(decode64(st(&empty, "ciphertext"), None).unwrap().len(), 16);
        assert!(decrypt_local(key, exchange, &empty, b"")
            .unwrap()
            .is_empty());
        use base64::{engine::general_purpose::STANDARD, Engine};
        for f in ["salt", "nonce", "aad", "kem_ciphertext", "ciphertext"] {
            let mut bad = packet.clone();
            let mut b = decode64(st(&bad, f), None).unwrap();
            b[0] ^= 1;
            bad[f] = json!(STANDARD.encode(b));
            assert!(decrypt_local(
                key,
                exchange,
                &bad,
                &decode64(st(packet, "aad"), None).unwrap()
            )
            .is_err())
        }
        for (f, v) in [
            ("kdf", json!("unknown")),
            ("profile_revision", json!(99)),
            ("key_id", json!("f".repeat(32))),
            ("format", json!("v2")),
            (
                "format",
                json!(if st(packet, "format") == "keyloom-local-aes-v1" {
                    "keyloom-local-chacha20poly1305-v1"
                } else {
                    "keyloom-local-aes-v1"
                }),
            ),
            ("extra", json!("x")),
        ] {
            let mut bad = packet.clone();
            bad[f] = v;
            assert!(decrypt_local(
                key,
                exchange,
                &bad,
                &decode64(st(packet, "aad"), None).unwrap()
            )
            .is_err())
        }
    }
}
#[test]
fn defaults_fail_closed() {
    assert!(Client::new("http://localhost", "test".into(), Options::default()).is_err());
    let c = Client::new("https://example.test", "test".into(), Options::default()).unwrap();
    assert!(!format!("{c:?}").contains("test"));
    assert!(c.sign_message(&"0".repeat(32), b"document").is_err());
    assert!(c.get_key("../system/unseal").is_err());
    for v in ["AA", "AB==", "a===", "@@=="] {
        assert!(decode64(v, None).is_err())
    }
}
#[test]
fn live() {
    let Ok(path) = std::env::var("KEYLOOM_TEST_CONFIG") else {
        return;
    };
    let cfg = load(&path);
    let c = Client::with_token_provider(
        "http://localhost",
        {
            let path = st(&cfg, "token_file").to_string();
            move || {
                std::fs::read_to_string(&path)
                    .map(|s| s.trim().to_string())
                    .map_err(|_| Error::Protocol)
            }
        },
        Options {
            unix_socket: Some(st(&cfg, "socket").into()),
            ..Options::default()
        },
    )
    .unwrap();
    let doc = decode64(st(&cfg, "document"), None).unwrap();
    let out = std::path::Path::new(st(&cfg, "output"));
    if std::env::var("KEYLOOM_TEST_PHASE").unwrap() == "sealed" {
        assert!(matches!(c.profiles(),Err(Error::Api{status:503,code}) if code=="sealed"));
        return;
    }
    if std::env::var("KEYLOOM_TEST_PHASE").unwrap() == "produce" {
        let mut result = json!({});
        for n in ["384", "512"] {
            result[format!("signature{n}")] =
                c.sign_document(&cfg[format!("sign{n}")], &doc).unwrap();
            result[format!("packet{n}")] = c
                .encrypt_document(&cfg[format!("enc{n}")], &doc, b"customer=private")
                .unwrap()
        }
        result["packetchacha"] = c
            .encrypt_document(&cfg["encchacha"], &doc, b"customer=private")
            .unwrap();
        result["packetchacha512"] = c
            .encrypt_document(&cfg["encchacha512"], &doc, b"customer=private")
            .unwrap();
        std::fs::write(out.join("rust.json"), serde_json::to_vec(&result).unwrap()).unwrap();
        c.profiles().unwrap();
        let pk = decode64(cfg["public_keys"][3].as_str().unwrap(), Some(1568)).unwrap();
        let registered = c
            .register_public(
                "customer-encryption-chacha20-poly1305-sha512",
                Some(1),
                &pk,
                None,
            )
            .unwrap();
        let ex = c.encapsulate(st(&registered, "key_id")).unwrap();
        assert!(matches!(
            c.decapsulate(
                st(&registered, "key_id"),
                &decode64(st(&ex, "ciphertext"), Some(1568)).unwrap()
            ),
            Err(Error::Api { status: 403, .. })
        ));
        let raw = Client::new(
            "http://localhost",
            st(&cfg, "token").into(),
            Options {
                unix_socket: Some(st(&cfg, "socket").into()),
                allow_message_signing: true,
                ..Options::default()
            },
        )
        .unwrap();
        let mk = raw.create_key("document-signing", Some(2)).unwrap();
        let message =
            serde_json::to_vec(&json!({"purpose":mk["context"],"payload":{"fixture":"rust"}}))
                .unwrap();
        let ms = raw.sign_message(st(&mk, "key_id"), &message).unwrap();
        assert_eq!(
            raw.verify_message(
                st(&mk, "key_id"),
                &message,
                &decode64(st(&ms, "signature"), Some(4627)).unwrap()
            )
            .unwrap()["valid"],
            true
        );
        let t = c.create_key("encryption-aes-sha384", Some(1)).unwrap();
        let r = c
            .rotate_key(st(&t, "key_id"), "encryption-aes-sha512", Some(1))
            .unwrap();
        c.disable_key(st(&t, "key_id")).unwrap();
        c.delete_key(st(&t, "key_id")).unwrap();
        c.get_key(st(&r, "key_id")).unwrap();
    } else {
        for p in std::fs::read_dir(out).unwrap() {
            let r = load(p.unwrap().path().to_str().unwrap());
            assert_eq!(
                &*c.decrypt_document(
                    &cfg["encchacha512"],
                    &r["packetchacha512"],
                    b"customer=private"
                )
                .unwrap(),
                &doc
            );
            assert_eq!(
                &*c.decrypt_document(&cfg["encchacha"], &r["packetchacha"], b"customer=private")
                    .unwrap(),
                &doc
            );
            for n in ["384", "512"] {
                assert!(c
                    .verify_document(&cfg[format!("sign{n}")], &doc, &r[format!("signature{n}")])
                    .unwrap());
                assert_eq!(
                    &*c.decrypt_document(
                        &cfg[format!("enc{n}")],
                        &r[format!("packet{n}")],
                        b"customer=private"
                    )
                    .unwrap(),
                    &doc
                )
            }
        }
    }
}

#[test]
fn credential_provider_refreshes_and_rejects_invalid_values() {
    use std::io::{BufRead, Write};
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let server = std::thread::spawn(move || {
        for expected in ["first-credential", "second-credential"] {
            let (mut stream, _) = listener.accept().unwrap();
            let mut headers = String::new();
            {
                let mut reader = std::io::BufReader::new(&mut stream);
                loop {
                    let mut line = String::new();
                    reader.read_line(&mut line).unwrap();
                    if line == "\r\n" {
                        break;
                    }
                    headers.push_str(&line);
                }
            }
            assert!(headers
                .to_ascii_lowercase()
                .contains(&format!("authorization: bearer {expected}")));
            let body = r#"{"api_version":"v1","profiles":[]}"#;
            write!(
                stream,
                "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: {}\r\n\r\n{}",
                body.len(),
                body
            )
            .unwrap();
        }
    });
    let token = std::sync::Arc::new(std::sync::Mutex::new("first-credential".to_string()));
    let state = token.clone();
    let client = Client::with_token_provider(
        &format!("http://{address}"),
        move || Ok(state.lock().unwrap().clone()),
        Options {
            allow_insecure_http: true,
            ..Default::default()
        },
    )
    .unwrap();
    client.profiles().unwrap();
    *token.lock().unwrap() = "second-credential".into();
    client.profiles().unwrap();
    *token.lock().unwrap() = "invalid\ncredential".into();
    assert!(matches!(client.profiles(), Err(Error::Protocol)));
    server.join().unwrap();
}
