use super::SUPERVISOR_SPOOL_MAX_BYTES;

const SPOOL_MAGIC: &[u8; 8] = b"OMSP001\0";
pub(super) const SPOOL_HEADER_BYTES: usize = 16;

pub(super) fn encode_spool(base_offset: u64, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(SPOOL_HEADER_BYTES + payload.len());
    out.extend_from_slice(SPOOL_MAGIC);
    out.extend_from_slice(&base_offset.to_le_bytes());
    out.extend_from_slice(payload);
    out
}

pub(super) fn decode_spool(bytes: &[u8]) -> Result<(u64, Vec<u8>), String> {
    if bytes.len() < SPOOL_HEADER_BYTES || &bytes[..8] != SPOOL_MAGIC {
        return Err("supervisor spool header is corrupt".into());
    }
    if bytes.len() > SUPERVISOR_SPOOL_MAX_BYTES + SPOOL_HEADER_BYTES {
        return Err("supervisor spool exceeds retained byte budget".into());
    }
    let mut base = [0_u8; 8];
    base.copy_from_slice(&bytes[8..SPOOL_HEADER_BYTES]);
    Ok((
        u64::from_le_bytes(base),
        bytes[SPOOL_HEADER_BYTES..].to_vec(),
    ))
}
