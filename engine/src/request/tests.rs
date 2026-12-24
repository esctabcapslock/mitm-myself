use super::*;
use std::io::Write;

fn from_hex(text: &str) -> Vec<u8> {
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
        .collect()
}

#[test]
fn compressed_bodies_are_decoded_and_bad_ones_are_left_alone() {
    let text = br#"{"messages":[{"content":"hello hello hello"}]}"#;
    // Made with the reference encoders of each format.
    let samples = [
        ("gzip", {
            let mut encoder =
                flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
            encoder.write_all(text).unwrap();
            encoder.finish().unwrap()
        }),
        ("deflate", from_hex("789cab56ca4d2d2e4e4c4f2d56b28aae564acecf2b49cd2b51b252ca48cdc9c9574022956a636b01868b10b8")),
        ("deflate", from_hex("ab56ca4d2d2e4e4c4f2d56b28aae564acecf2b49cd2b51b252ca48cdc9c9574022956a636b01")),
        ("br", from_hex("1b2d00f88dd315f32384752f45b6f652a7ab0f36e0442cc9f2c1ef034800051cac47532c3db901")),
        ("zstd", from_hex("28b52ffd202e55010034027b226d65737361676573223a5b7b22636f6e74656e74223a2268656c6c6f20227d5d7d0100c7284e")),
    ];
    for (coding, packed) in samples {
        assert_ne!(packed, text, "{coding}");
        assert_eq!(
            decode_body(coding, &packed).as_deref(),
            Some(&text[..]),
            "{coding}"
        );
    }
    // Codings listed in order are undone from the end.
    let gzipped = {
        let mut encoder = flate2::write::GzEncoder::new(Vec::new(), flate2::Compression::default());
        encoder.write_all(text).unwrap();
        encoder.finish().unwrap()
    };
    assert_eq!(
        decode_body("identity, gzip", &gzipped).as_deref(),
        Some(&text[..])
    );
    for (coding, data) in [
        ("gzip", &b"not gzip"[..]),
        ("br", b"\xff\xff"),
        ("zstd", b"nope"),
        ("compress", b"x"),
    ] {
        assert!(decode_body(coding, data).is_none(), "{coding}");
    }

    let input = format!(
        "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Encoding: GZip\r\nContent-Length: {}\r\n\r\n",
        gzipped.len()
    );
    let mut bytes = input.into_bytes();
    bytes.extend_from_slice(&gzipped);
    let parsed = request(&mut bytes.as_slice(), "example.org", 443).unwrap();
    assert_eq!(parsed.encoding.as_deref(), Some("GZip"));
    assert_eq!(parsed.body(), gzipped);
    // The header is kept for the original body and dropped for a replacement.
    assert!(String::from_utf8_lossy(&parsed.wire(parsed.body(), true))
        .contains("Content-Encoding: GZip\r\n"));
    assert!(!String::from_utf8_lossy(&parsed.wire(b"new", false)).contains("Content-Encoding"));
}

#[test]
fn large_bodies_stream_and_chunked_bodies_are_decoded() {
    let large = format!(
        "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: {}\r\n\r\n",
        MAX_BODY + 1
    );
    let parsed = request(&mut large.as_bytes(), "example.org", 443).unwrap();
    assert_eq!(parsed.rest, Rest::Length(MAX_BODY as u64 + 1));
    assert!(parsed.body().is_empty());
    let wire = parsed.wire(&[], true);
    assert!(wire.ends_with(
        format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            MAX_BODY + 1
        )
        .as_bytes()
    ));

    // Small chunked bodies are joined, so rules see them whole and a length is sent.
    let chunked = b"POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n3;x=1\r\npon\r\n0\r\nTrail: 1\r\n\r\n";
    let parsed = request(&mut chunked.as_slice(), "example.org", 443).unwrap();
    assert_eq!(parsed.rest, Rest::None);
    assert_eq!(parsed.body(), b"pingpon");
    let wire = parsed.wire(parsed.body(), true);
    assert!(!String::from_utf8_lossy(&wire).contains("Transfer-Encoding"));
    assert!(wire.ends_with(b"Content-Length: 7\r\nConnection: close\r\n\r\npingpon"));

    // Bad framing is rejected.
    for bad in ["zz\r\n", "4\r\nping", "4\r\npingXX"] {
        let input = format!(
            "POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n{bad}"
        );
        assert!(request(&mut input.as_bytes(), "example.org", 443).is_err());
    }

    // The rest of an oversized chunked body is forwarded as received.
    let mut out = Vec::new();
    let written = forward_chunks(&mut b"ping\r\n0\r\n\r\n".as_slice(), &mut out, Some(4)).unwrap();
    assert_eq!(out, b"4\r\nping\r\n0\r\n\r\n");
    assert_eq!(written, out.len() as u64);

    // Chunks buffered before the overflow are not sent unframed ahead of the chunked body.
    let input = format!(
        "POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nping\r\n{MAX_BODY:x}\r\n"
    );
    let parsed = request(&mut input.as_bytes(), "example.org", 443).unwrap();
    assert_eq!(parsed.rest, Rest::Chunked(MAX_BODY as u64));
    assert_eq!(parsed.body(), b"ping");
    assert!(parsed
        .wire(parsed.body(), true)
        .ends_with(b"Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n"));
}

#[test]
fn websocket_handshakes_are_forwarded_and_rejections_are_named() {
    let handshake = "GET /ws HTTP/1.1\r\nHost: example.org\r\nConnection: keep-alive, Upgrade\r\nUpgrade: WebSocket\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c2FtcGxlIG5vbmNlIDAwMQ==\r\n\r\n";
    let parsed = request(&mut handshake.as_bytes(), "example.org", 443).unwrap();
    assert!(parsed.websocket);
    assert_eq!(
        parsed.wire(parsed.body(), true),
        b"GET /ws HTTP/1.1\r\nHost: example.org\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: c2FtcGxlIG5vbmNlIDAwMQ==\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
    );
    let reason = |input: &str| {
        request(&mut input.as_bytes(), "example.org", 443)
            .err()
            .map(|error| error.to_string())
            .unwrap_or_default()
    };
    for (input, named) in [
        (
            "GET / HTTP/1.1\r\nHost: example.org\r\nConnection: Upgrade\r\nUpgrade: h2c\r\n\r\n",
            "(Upgrade: h2c)",
        ),
        (
            "GET / HTTP/1.1\r\nHost: example.org\r\nUpgrade: websocket\r\n\r\n",
            "(WebSocket handshake that is not a bodiless GET)",
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.org\r\nConnection: Upgrade\r\nUpgrade: websocket\r\nContent-Length: 1\r\n\r\nx",
            "(WebSocket handshake that is not a bodiless GET)",
        ),
        (
            "POST / HTTP/1.1\r\nHost: example.org\r\nExpect: 100-continue\r\n\r\n",
            "(Expect: 100-continue)",
        ),
        (
            "GET / HTTP/1.1\r\nHost: example.org\r\nConnection: HTTP2-Settings\r\n\r\n",
            "(Connection: http2-settings)",
        ),
        ("", NO_REQUEST),
        ("GET / HTTP/1.1\r\nHost: example.org\r\n", "the connection closed mid-request"),
        ("GET / HTTP/1.1\r\nHost: other.example\r\n\r\n", "(Host other.example on a connection to example.org)"),
        ("GET / HTTP/1.1\r\n\r\n", "(no Host header)"),
        ("GET / HTTP/1.0\r\nHost: example.org\r\n\r\n", "(version HTTP/1.0)"),
        ("OPTIONS * HTTP/1.1\r\nHost: example.org\r\n\r\n", "(request target that is not a path)"),
        ("GET /secret?token=abc HTTP/1.1\r\nHost: example.org\r\nX-Key: a\x01b\r\n\r\n", "(control characters in the X-Key header)"),
        ("POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: gzip\r\n\r\n", "(Transfer-Encoding: gzip)"),
    ] {
        assert!(reason(input).ends_with(named), "{input}: {}", reason(input));
    }
    // Reasons never repeat the path or header values, which can hold credentials.
    assert!(!reason(
        "GET /secret?token=abc HTTP/1.1\r\nHost: example.org\r\nX-Key: a\x01b\r\n\r\n"
    )
    .contains("token"));
}

#[test]
fn oversized_chunk_sizes_and_duplicate_encodings_are_rejected() {
    for bad in [
        "4\r\nping\r\nffffffffffffffff\r\n",
        "+4\r\nping\r\n0\r\n\r\n",
        "ffffffffffffffff\r\n",
    ] {
        let input = format!(
            "POST / HTTP/1.1\r\nHost: example.org\r\nTransfer-Encoding: chunked\r\n\r\n{bad}"
        );
        // Must fail or stream, never panic or allocate the claimed size.
        let _ = request(&mut input.as_bytes(), "example.org", 443);
    }
    let input = "POST / HTTP/1.1\r\nHost: example.org\r\nContent-Encoding: gzip\r\nContent-Encoding: br\r\n\r\n";
    assert!(request(&mut input.as_bytes(), "example.org", 443).is_err());
    let mut out = Vec::new();
    assert!(forward_chunks(&mut b"".as_slice(), &mut out, Some(u64::MAX)).is_err());
}

#[test]
fn request_rejects_ambiguous_framing_and_wrong_authority() {
    for headers in [
        "Host: other.example\r\n",
        "Host: example.org\r\nContent-Length: 0\r\nContent-Length: 0\r\n",
        "Host: example.org\r\nTransfer-Encoding: gzip, chunked\r\n",
        "Host: example.org\r\nTransfer-Encoding: chunked\r\nContent-Length: 4\r\n",
    ] {
        let input = format!("POST / HTTP/1.1\r\n{headers}\r\n");
        assert!(request(&mut input.as_bytes(), "example.org", 443).is_err());
    }

    let input = b"POST / HTTP/1.1\r\nHost: example.org\r\nContent-Length: 4\r\nConnection: keep-alive\r\n\r\npingGET";
    let parsed = request(&mut input.as_slice(), "example.org", 443).unwrap();
    assert_eq!(parsed.inspected, &input[..input.len() - 3]);
    let wire = parsed.wire(parsed.body(), true);
    assert!(wire.ends_with(b"Content-Length: 4\r\nConnection: close\r\n\r\nping"));
    assert!(parsed
        .wire(b"longer", false)
        .ends_with(b"Content-Length: 6\r\nConnection: close\r\n\r\nlonger"));
}
