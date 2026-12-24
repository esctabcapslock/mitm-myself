//! One request: buffered, inspected, and forwarded.
use super::{
    body::{Counted, Outgoing},
    upstream::Upstream,
    Active, Job, Totals,
};
use crate::request::{decode_body, Budget, MAX_BODY};
use bytes::Bytes;
use http::{
    header::{self, HeaderName},
    HeaderMap, Method, Request, Response, StatusCode, Version,
};
use hyper::body::Incoming;
use std::{io, rc::Rc, time::Duration};
use tokio::sync::{mpsc, oneshot};

/// How long a request body of unknown length may pause before it is streamed. The app may be
/// waiting for the reply before it sends more, as gRPC calls do.
const BODY_PAUSE: Duration = Duration::from_secs(5);
const GRPC_PAUSE: Duration = Duration::from_millis(250);

/// Model replies can take minutes to start.
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(600);

pub(super) struct Shared {
    pub(super) upstream: Upstream,
    pub(super) authority: String,
    pub(super) jobs: mpsc::Sender<Job>,
    pub(super) totals: Rc<Totals>,
}

pub(super) type Reply = Response<Counted>;

fn status(code: StatusCode) -> Reply {
    let mut response = Response::new(Counted {
        inner: None,
        received: None,
        _active: None,
    });
    *response.status_mut() = code;
    response
}

pub(super) async fn handle(shared: Rc<Shared>, request: Request<Incoming>) -> io::Result<Reply> {
    let active = Active::new(&shared.totals);
    if request.method() == Method::CONNECT {
        return Ok(status(StatusCode::NOT_IMPLEMENTED));
    }
    if request.uri().scheme_str() != Some("https") {
        return Ok(status(StatusCode::BAD_REQUEST));
    }
    // The stream must be for the host the certificate was issued for.
    let matches = |value: &str| {
        // The default port may be spelled out.
        let value = value.strip_suffix(":443").unwrap_or(value);
        value.eq_ignore_ascii_case(&shared.authority)
    };
    let host_header = request
        .headers()
        .get(header::HOST)
        .map(|value| value.to_str().unwrap_or(""));
    if !request
        .uri()
        .authority()
        .is_some_and(|a| matches(a.as_str()))
        || host_header.is_some_and(|value| !matches(value))
    {
        return Ok(status(StatusCode::MISDIRECTED_REQUEST));
    }

    let (parts, body) = request.into_parts();
    let declared = parts
        .headers
        .get(header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok()?.parse::<u64>().ok());
    let mut budget = Budget::default();
    let grpc = parts
        .headers
        .get(header::CONTENT_TYPE)
        .is_some_and(|value| value.as_bytes().starts_with(b"application/grpc"));
    // A body of declared length is sure to end, so it is waited for.
    let pause = match declared {
        Some(_) => None,
        None if grpc => Some(GRPC_PAUSE),
        None => Some(BODY_PAUSE),
    };
    let (buffered, rest) = buffer(body, declared, pause, &mut budget).await?;
    let encoding = joined(&parts.headers, &header::CONTENT_ENCODING);
    let decoded = match (&encoding, rest.is_none()) {
        (Some(Some(encoding)), true) => decode_body(encoding, &buffered),
        _ => None,
    };
    let partial = rest.is_some() || (encoding.is_some() && decoded.is_none());
    shared
        .totals
        .partial
        .set(shared.totals.partial.get() || partial);

    let view = view(&parts, "HTTP/2", decoded.as_deref().unwrap_or(&buffered));
    let (reply, answer) = oneshot::channel();
    shared
        .jobs
        .send(Job {
            view,
            partial,
            reply,
        })
        .await
        .map_err(|_| io::Error::other("inspection stopped"))?;
    let replacement = match answer
        .await
        .map_err(|_| io::Error::other("inspection stopped"))?
    {
        Ok(replacement) => replacement,
        Err(error) => {
            // A refused stream is reset; other streams on the connection go on.
            shared
                .totals
                .refused
                .borrow_mut()
                .get_or_insert_with(|| error.to_string());
            return Err(error);
        }
    };
    // Streamed or undecodable bodies cannot be replaced under their original framing.
    let replacement = replacement.filter(|_| !partial);

    let mut headers = parts.headers;
    strip_hop_by_hop(&mut headers);
    headers.remove(header::CONTENT_LENGTH);
    let body = match replacement {
        Some(body) => {
            headers.remove(header::CONTENT_ENCODING);
            Outgoing::new(Bytes::from(body), None, None, budget, &shared.totals)
        }
        None => {
            let length = rest.as_ref().and(declared);
            Outgoing::new(Bytes::from(buffered), rest, length, budget, &shared.totals)
        }
    };
    let response = tokio::time::timeout(
        RESPONSE_TIMEOUT,
        shared
            .upstream
            .send(parts.method, &parts.uri, &shared.authority, headers, body),
    )
    .await??;
    let (mut parts, body) = response.into_parts();
    strip_hop_by_hop(&mut parts.headers);
    parts.version = Version::HTTP_2;
    Ok(Response::from_parts(
        parts,
        Counted {
            inner: Some(body),
            received: Some(shared.totals.clone()),
            _active: Some(active),
        },
    ))
}

/// All values of a header joined as one list; `Some(None)` if a value is not text.
pub(crate) fn joined(headers: &HeaderMap, name: &HeaderName) -> Option<Option<String>> {
    let values: Vec<_> = headers.get_all(name).iter().collect();
    if values.is_empty() {
        return None;
    }
    Some(
        values
            .iter()
            .map(|value| value.to_str().ok())
            .collect::<Option<Vec<_>>>()
            .map(|values| values.join(", ")),
    )
}

/// Buffers the body for inspection, up to the limit and the shared memory budget.
/// A larger body, or one that stops for `pause`, is returned as its buffered start and the
/// unread rest.
pub(super) async fn buffer(
    mut body: Incoming,
    declared: Option<u64>,
    pause: Option<Duration>,
    budget: &mut Budget,
) -> io::Result<(Vec<u8>, Option<Incoming>)> {
    use http_body_util::BodyExt;
    if declared.is_some_and(|length| length > MAX_BODY as u64) {
        return Ok((Vec::new(), Some(body)));
    }
    let mut buffered = Vec::new();
    loop {
        let next = match pause {
            Some(pause) => match tokio::time::timeout(pause, body.frame()).await {
                Ok(next) => next,
                Err(_) => return Ok((buffered, Some(body))),
            },
            None => body.frame().await,
        };
        let Some(frame) = next else {
            return Ok((buffered, None));
        };
        let frame = frame.map_err(io::Error::other)?;
        // Request trailers are dropped, as for HTTP/1.1.
        let Ok(data) = frame.into_data() else {
            continue;
        };
        if buffered.len() + data.len() > MAX_BODY || !budget.take(data.len()) {
            buffered.extend_from_slice(&data);
            return Ok((buffered, Some(body)));
        }
        buffered.extend_from_slice(&data);
    }
}

/// The request as HTTP/1.1-style text, so rules and previews read it like any other.
pub(crate) fn view(parts: &http::request::Parts, version: &str, body: &[u8]) -> Vec<u8> {
    let target = parts.uri.path_and_query().map_or("/", |path| path.as_str());
    let mut text = format!("{} {target} {version}\r\n", parts.method).into_bytes();
    if let Some(authority) = parts.uri.authority() {
        text.extend_from_slice(format!("host: {authority}\r\n").as_bytes());
    }
    for (name, value) in &parts.headers {
        if name == header::HOST {
            continue;
        }
        text.extend_from_slice(name.as_str().as_bytes());
        text.extend_from_slice(b": ");
        text.extend_from_slice(value.as_bytes());
        text.extend_from_slice(b"\r\n");
    }
    text.extend_from_slice(b"\r\n");
    text.extend_from_slice(body);
    text
}

/// Removes connection-specific headers, including any the Connection header names.
fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(header::CONNECTION)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|value| value.split(','))
        .filter_map(|name| HeaderName::from_bytes(name.trim().as_bytes()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in [
        "connection",
        "keep-alive",
        "proxy-connection",
        "proxy-authorization",
        "transfer-encoding",
        "upgrade",
    ] {
        headers.remove(name);
    }
}
