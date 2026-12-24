//! Chunked transfer framing.
use super::malformed;
use std::io::{self, BufRead, Read, Write};

pub(super) fn chunk_error() -> io::Error {
    malformed("invalid chunked framing")
}

/// Reads one chunk-size line, ignoring extensions.
pub(super) fn chunk_size(reader: &mut impl BufRead, line: &mut Vec<u8>) -> io::Result<u64> {
    line.clear();
    if reader.by_ref().take(4096).read_until(b'\n', line)? == 0 || !line.ends_with(b"\r\n") {
        return Err(chunk_error());
    }
    std::str::from_utf8(&line[..line.len() - 2])
        .ok()
        .and_then(|text| text.split(';').next())
        .map(str::trim)
        // `from_str_radix` also takes a sign; framing allows hex digits only.
        .filter(|text| !text.is_empty() && text.bytes().all(|b| b.is_ascii_hexdigit()))
        .and_then(|text| u64::from_str_radix(text, 16).ok())
        // Keeps `size + 2` and the casts below from overflowing.
        .filter(|size| *size <= i64::MAX as u64)
        .ok_or_else(chunk_error)
}

/// Forwards chunked framing as received, starting at a chunk of known size if given.
/// Returns the bytes written.
pub(crate) fn forward_chunks(
    reader: &mut impl BufRead,
    writer: &mut impl Write,
    mut first: Option<u64>,
) -> io::Result<u64> {
    let mut written = 0u64;
    let mut line = Vec::new();
    loop {
        let size = match first.take() {
            Some(size) => size,
            None => chunk_size(reader, &mut line)?,
        };
        let head = format!("{size:x}\r\n");
        writer.write_all(head.as_bytes())?;
        written += head.len() as u64;
        if size == 0 {
            // Optional trailers end with an empty line.
            loop {
                line.clear();
                if reader.by_ref().take(4096).read_until(b'\n', &mut line)? == 0
                    || !line.ends_with(b"\r\n")
                {
                    return Err(chunk_error());
                }
                writer.write_all(&line)?;
                written += line.len() as u64;
                if line == b"\r\n" {
                    return Ok(written);
                }
            }
        }
        // The chunk data and its closing CRLF.
        let wanted = size.checked_add(2).ok_or_else(chunk_error)?;
        let copied = io::copy(&mut reader.by_ref().take(wanted), writer)?;
        if copied != wanted {
            return Err(io::ErrorKind::UnexpectedEof.into());
        }
        written += copied;
    }
}
