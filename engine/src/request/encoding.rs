//! Content-Encoding of request bodies.
use super::MAX_BODY;
use std::io::Read;

/// Reads at most the buffer limit, or `None` if the data is invalid or larger.
fn read_limited(reader: impl Read) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    reader
        .take(MAX_BODY as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    (out.len() <= MAX_BODY).then_some(out)
}

/// Decodes a body that carries gzip, deflate, br, or zstd, or a list of them.
/// Returns `None` for an unknown coding or invalid data.
pub(crate) fn decode_body(encoding: &str, data: &[u8]) -> Option<Vec<u8>> {
    let mut current = std::borrow::Cow::Borrowed(data);
    // The list is in the order the codings were applied, so undo them from the end.
    for coding in encoding.rsplit(',') {
        current = match coding.trim().to_ascii_lowercase().as_str() {
            "" | "identity" => current,
            "gzip" | "x-gzip" => read_limited(flate2::read::MultiGzDecoder::new(&*current))?.into(),
            // Some senders omit the zlib wrapper that HTTP calls for.
            "deflate" => read_limited(flate2::read::ZlibDecoder::new(&*current))
                .or_else(|| read_limited(flate2::read::DeflateDecoder::new(&*current)))?
                .into(),
            "br" => read_limited(brotli_decompressor::Decompressor::new(&*current, 4096))?.into(),
            "zstd" => {
                read_limited(ruzstd::decoding::StreamingDecoder::new(&*current).ok()?)?.into()
            }
            _ => return None,
        };
    }
    Some(current.into_owned())
}
