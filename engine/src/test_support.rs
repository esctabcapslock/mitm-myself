//! Helpers shared by tests.

/// A DER certificate as PEM.
pub(crate) fn pem(der: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut text = String::from("-----BEGIN CERTIFICATE-----\n");
    for (index, chunk) in der.chunks(3).enumerate() {
        let value = chunk.iter().enumerate().fold(0_u32, |all, (i, byte)| {
            all | u32::from(*byte) << (16 - 8 * i)
        });
        for i in 0..4 {
            text.push(if i <= chunk.len() {
                char::from(TABLE[(value >> (18 - 6 * i) & 63) as usize])
            } else {
                '='
            });
        }
        if index % 16 == 15 {
            text.push('\n');
        }
    }
    text + "\n-----END CERTIFICATE-----\n"
}
