//! One HTTP/1.1 exchange over separate client and origin TLS sessions.
#[cfg(test)]
mod tests;

pub use crate::request::{MAX_BODY, MAX_INSPECTED};
use crate::{
    request::{decode_body, forward_chunks, request, Rest},
    tls::{Ech, EchKeys, Issuer, TlsStream},
};
use std::{
    ffi::CStr,
    io::{self, BufReader, Read, Write},
    net::TcpStream,
    time::Duration,
};

/// Relays one connection between an intercepted client socket and its origin socket.
/// The inspector receives each bounded plaintext request and may return a replacement body.
/// Its flag is true when only part of the request could be shown to it (streamed or undecodable
/// body), so it can refuse the request instead of letting rules be bypassed.
/// The forwarded request keeps its other headers and gets a matching Content-Length.
/// Apps that negotiate h2 are relayed over HTTP/2, one inspection per stream; others make one
/// HTTP/1.1 exchange. Both run over the same OpenSSL session, which also handles ECH.
/// The app's handshake comes first, so the origin is reached under the name it revealed,
/// which ECH can hide from `host` (then the outer public name).
/// Returns the bytes sent to and received from the origin and its TLS session.
pub fn relay(
    client: TcpStream,
    origin: TcpStream,
    host: &str,
    port: u16,
    server: Server<'_, '_>,
    ca_bundle: Option<&CStr>,
    mut inspect: impl FnMut(&[u8], bool) -> io::Result<Option<Vec<u8>>>,
) -> io::Result<Transfer> {
    for socket in [&client, &origin] {
        socket.set_read_timeout(Some(Duration::from_secs(15)))?;
        socket.set_write_timeout(Some(Duration::from_secs(15)))?;
    }
    // The socket is shared with the TLS stream, so its timeouts can be relaxed later.
    let client_control = client.try_clone()?;
    let named =
        TlsStream::accept_named(client, server.ech, host, server.issue).map_err(|error| {
            // A refusal or an ECH retry is the outcome itself, not a failed step.
            if error.kind() == io::ErrorKind::PermissionDenied
                || error.to_string().starts_with(crate::tls::ECH_RETRY_SENT)
            {
                error
            } else if let Some(failure) = crate::tls::HandshakeFailure::of(&error) {
                // Keeps the ClientHello so the failure can be diagnosed.
                io::Error::other(crate::tls::HandshakeFailure {
                    message: format!("app TLS: {}", failure.message),
                    hello: failure.hello.clone(),
                })
            } else {
                stage("app TLS")(error)
            }
        })?;
    let (name, ech) = (named.name, named.ech);
    // Without decryption the handshake carries the name the helper routed by.
    if !matches!(ech, Ech::Accepted { .. }) && !name.eq_ignore_ascii_case(host) {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("app TLS: server name {name} does not match {host}"),
        ));
    }
    // Some apps, such as Firefox, finish the handshake before ending it to retry ECH, so the
    // alert arrives with the first read.
    let retried = |error: io::Error| retry_outcome(error, &ech, &name);
    let config = (server.origin_ech)(&name, port);
    if named.h2 {
        let mut transfer = crate::http2::relay(
            named.stream,
            origin,
            &name,
            port,
            ca_bundle,
            config.as_deref(),
            inspect,
        )
        .map_err(retried)?;
        transfer.ech = ech;
        return Ok(transfer);
    }
    let mut downstream = BufReader::new(named.stream);
    let (mut upstream, origin_ech) =
        TlsStream::connect_origin(origin, &name, ca_bundle, false, config.as_deref())
            .map_err(stage("server TLS"))?;
    let captured = request(&mut downstream, &name, port)
        .map_err(retried)
        .map_err(|error| {
            if error.to_string().starts_with(crate::tls::ECH_RETRY_SENT) {
                error
            } else {
                stage("reading the request")(error)
            }
        })?;
    // Rules and the preview see a compressed body decoded. If a rule changes it, the new body is
    // sent as plain text without the Content-Encoding header.
    let decoded = match (&captured.encoding, captured.rest == Rest::None) {
        (Some(encoding), true) => decode_body(encoding, captured.body()),
        _ => None,
    };
    let partial = captured.rest != Rest::None || (captured.encoding.is_some() && decoded.is_none());
    let replacement = match &decoded {
        Some(plain) => {
            let mut view = captured.inspected[..captured.header_len].to_vec();
            view.extend_from_slice(plain);
            inspect(&view, partial)?
        }
        None => inspect(&captured.inspected, partial)?,
    };
    // Streamed bodies cannot be replaced, and neither can ones whose coding is not understood:
    // the replacement would be sent under the wrong label.
    let replacement = replacement.filter(|_| {
        captured.rest == Rest::None && (captured.encoding.is_none() || decoded.is_some())
    });
    let forwarded = captured.wire(
        replacement.as_deref().unwrap_or(captured.body()),
        replacement.is_none(),
    );
    upstream
        .write_all(&forwarded)
        .map_err(stage("sending to the server"))?;
    let mut sent = forwarded.len() as u64;
    if captured.websocket {
        // The handshake was inspected; the frames that follow are relayed as they are.
        let early = downstream.buffer().to_vec();
        let tls = upstream.description();
        let (up, down) = websocket(downstream.into_inner(), upstream, &early)
            .map_err(stage("relaying WebSocket"))?;
        return Ok(Transfer {
            sent: sent + up,
            received: down,
            tls,
            partial,
            protocol: "WebSocket",
            refused: None,
            host: name,
            ech,
            origin_ech,
        });
    }
    // Uploads and model replies can pause for minutes, so idle limits are longer from here on.
    client_control.set_read_timeout(Some(Duration::from_secs(120)))?;
    client_control.set_write_timeout(Some(Duration::from_secs(120)))?;
    // Set through the session, because an ECH retry replaces the first origin socket.
    upstream.set_timeouts(Duration::from_secs(600), Duration::from_secs(120))?;
    match captured.rest {
        Rest::None => {}
        Rest::Length(length) => {
            let copied = io::copy(&mut (&mut downstream).take(length), &mut upstream)
                .map_err(stage("sending the request body"))?;
            if copied != length {
                return Err(stage("sending the request body")(
                    io::ErrorKind::UnexpectedEof.into(),
                ));
            }
            sent += copied;
        }
        Rest::Chunked(next) => {
            // The buffered chunks go out as one chunk, then the rest as received.
            let buffered = captured.body();
            if !buffered.is_empty() {
                upstream
                    .write_all(format!("{:x}\r\n", buffered.len()).as_bytes())
                    .and_then(|()| upstream.write_all(buffered))
                    .and_then(|()| upstream.write_all(b"\r\n"))
                    .map_err(stage("sending the request body"))?;
                sent += buffered.len() as u64;
            }
            sent += forward_chunks(&mut downstream, &mut upstream, Some(next))
                .map_err(stage("sending the request body"))?;
        }
    }
    let mut downstream = downstream.into_inner();
    let mut upstream = BufReader::new(upstream);
    let head =
        closing_head(&mut upstream, &mut downstream).map_err(stage("relaying the response"))?;
    let received =
        head + io::copy(&mut upstream, &mut downstream).map_err(stage("relaying the response"))?;
    let upstream = upstream.into_inner();
    downstream.finish()?;
    Ok(Transfer {
        sent,
        received,
        tls: upstream.description(),
        partial,
        protocol: "HTTP/1.1",
        refused: None,
        host: name,
        ech,
        origin_ech,
    })
}

/// Relays the response head, marked so the app does not reuse the connection: the proxy makes
/// one exchange per connection, and a request sent on a closed one is reset. Interim (1xx)
/// heads pass unchanged. Returns the bytes read from the server.
fn closing_head(server: &mut impl io::BufRead, app: &mut impl Write) -> io::Result<u64> {
    use io::BufRead as _;
    const MAX_HEAD: usize = 64 * 1024;
    let mut read = 0;
    loop {
        let mut head = Vec::new();
        loop {
            let start = head.len();
            let n = (&mut *server)
                .take((MAX_HEAD - start) as u64)
                .read_until(b'\n', &mut head)?;
            if n == 0 || !head.ends_with(b"\n") {
                // Too long, or the server ended early: pass along what arrived.
                app.write_all(&head)?;
                return Ok(read + head.len() as u64);
            }
            if matches!(&head[start..], b"\r\n" | b"\n") {
                break;
            }
        }
        read += head.len() as u64;
        let interim = head.starts_with(b"HTTP/1.1 1") || head.starts_with(b"HTTP/1.0 1");
        if interim && !head.starts_with(b"HTTP/1.1 101") {
            app.write_all(&head)?;
            continue;
        }
        let mut lines: Vec<&[u8]> = head.split_inclusive(|&byte| byte == b'\n').collect();
        let end = lines.pop().unwrap_or(b"\r\n");
        let mut out = Vec::with_capacity(head.len() + 19);
        for line in lines {
            let name = line.split(|&byte| byte == b':').next().unwrap_or_default();
            let name = name.trim_ascii();
            if !["connection", "keep-alive", "proxy-connection"]
                .iter()
                .any(|hop| name.eq_ignore_ascii_case(hop.as_bytes()))
            {
                out.extend_from_slice(line);
            }
        }
        out.extend_from_slice(b"Connection: close\r\n");
        out.extend_from_slice(end);
        app.write_all(&out)?;
        return Ok(read);
    }
}

/// Relays both ways until either side ends, starting with bytes the app sent after its handshake.
/// Returns the bytes sent to and received from the server. The connection lasts as long as the
/// app and server keep it, as it would without the proxy.
fn websocket(app: TlsStream, server: TlsStream, early: &[u8]) -> io::Result<(u64, u64)> {
    use tokio::io::AsyncWriteExt;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async move {
        let (mut app_read, mut app_write) = tokio::io::split(app.into_async()?);
        let (mut server_read, mut server_write) = tokio::io::split(server.into_async()?);
        server_write.write_all(early).await?;
        let upload = async {
            let copied = tokio::io::copy(&mut app_read, &mut server_write).await;
            let _ = server_write.shutdown().await;
            copied
        };
        let download = async {
            let copied = tokio::io::copy(&mut server_read, &mut app_write).await;
            let _ = app_write.shutdown().await;
            copied
        };
        let (mut upload, mut download) = (std::pin::pin!(upload), std::pin::pin!(download));
        // One side ending lets the other finish; one side failing ends both.
        let (up, down) = tokio::select! {
            up = &mut upload => match up {
                Ok(_) => (up, download.await),
                Err(_) => (up, Ok(0)),
            },
            down = &mut download => match down {
                Ok(_) => (upload.await, down),
                Err(_) => (Ok(0), down),
            },
        };
        // An app or server that drops the connection ends the relay rather than failing it.
        let ended = |result: io::Result<u64>| match result {
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::BrokenPipe
                        | io::ErrorKind::ConnectionReset
                        | io::ErrorKind::UnexpectedEof
                ) =>
            {
                Ok(0)
            }
            other => other,
        };
        Ok((ended(up)? + early.len() as u64, ended(down)?))
    })
}

/// The app's ECH could not be read and it ended the session to retry with the proxy's key.
fn retry_outcome(error: io::Error, ech: &Ech, outer: &str) -> io::Error {
    if matches!(ech, Ech::Grease) && error.to_string().contains(crate::tls::ECH_REQUIRED) {
        crate::tls::ech_retry_sent(outer)
    } else {
        error
    }
}

/// How the proxy presents itself to the app.
pub struct Server<'a, 'b> {
    /// The proxy's ECH key, so ECH ClientHellos can be decrypted or answered with retry configs.
    pub ech: Option<&'a EchKeys>,
    /// Issues the certificate for the name the app asked for, or refuses it with a reason.
    pub issue: &'a mut Issuer<'b>,
    /// The ECHConfigList a server publishes, by name and port, so the connection to it can
    /// keep the name encrypted.
    pub origin_ech: &'a dyn Fn(&str, u16) -> Option<Vec<u8>>,
}

/// Adds the step that failed to an error, so a failed inspection can say why.
fn stage(step: &'static str) -> impl Fn(io::Error) -> io::Error {
    move |error| io::Error::new(error.kind(), format!("{step}: {error}"))
}

/// What one relayed connection moved, and the TLS session the origin negotiated.
pub struct Transfer {
    pub sent: u64,
    pub received: u64,
    pub tls: Option<String>,
    /// A body was streamed or could not be decoded, so rules saw only part of it.
    pub partial: bool,
    /// HTTP version spoken with the app.
    pub protocol: &'static str,
    /// Why the inspector refused a stream, when others on the connection may have gone on.
    pub refused: Option<String>,
    /// The name the app connected to; under ECH, the decrypted inner name.
    pub host: String,
    pub ech: Ech,
    /// Whether the connection to the server used ECH.
    pub origin_ech: crate::tls::OriginEch,
}
