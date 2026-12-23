use crate::error::{BugleysError, Result};

/// Minimal protobuf wire helpers mirroring `lib/Utils/proto-wire.js`.
pub fn encode_varint(mut value: u64) -> Vec<u8> {
    let mut bytes = Vec::with_capacity(10);
    while value > 0x7f {
        bytes.push(((value & 0x7f) as u8) | 0x80);
        value >>= 7;
    }
    bytes.push(value as u8);
    bytes
}

pub fn string_field(field: u32, value: &str) -> Vec<u8> {
    bytes_field(field, value.as_bytes())
}

pub fn bytes_field(field: u32, data: &[u8]) -> Vec<u8> {
    let mut out = encode_varint(u64::from(field) * 8 + 2);
    out.extend_from_slice(&encode_varint(data.len() as u64));
    out.extend_from_slice(data);
    out
}

pub fn varint_field(field: u32, value: u64) -> Vec<u8> {
    let mut out = encode_varint(u64::from(field) * 8);
    out.extend_from_slice(&encode_varint(value));
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WireValue<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireField<'a> {
    pub field: u32,
    pub wire_type: u8,
    pub value: WireValue<'a>,
}

pub fn read_fields<'a>(buf: &'a [u8]) -> Result<Vec<WireField<'a>>> {
    let mut pos = 0usize;
    let mut fields = Vec::new();

    let read_varint = |p: &mut usize| -> Result<u64> {
        let mut result = 0u64;
        let mut shift = 0u32;
        loop {
            if *p >= buf.len() {
                return Err(BugleysError::boom(400, "truncated varint in protobuf data"));
            }
            let byte = buf[*p];
            *p += 1;
            if shift == 63 && byte > 1 {
                return Err(BugleysError::boom(400, "invalid varint in protobuf data"));
            }
            result |= u64::from(byte & 0x7f) << shift;
            if (byte & 0x80) == 0 {
                return Ok(result);
            }
            shift += 7;
        }
    };

    while pos < buf.len() {
        let key = read_varint(&mut pos)?;
        let field = (key / 8) as u32;
        if field == 0 || key > u64::from(u32::MAX) {
            return Err(BugleysError::boom(
                400,
                "invalid field tag in protobuf data",
            ));
        }
        let wire_type = (key % 8) as u8;
        match wire_type {
            0 => {
                let value = read_varint(&mut pos)?;
                fields.push(WireField {
                    field,
                    wire_type,
                    value: WireValue::Varint(value),
                });
            }
            1 => {
                if pos + 8 > buf.len() {
                    return Err(BugleysError::boom(400, "truncated field in protobuf data"));
                }
                pos += 8;
            }
            2 => {
                let length = read_varint(&mut pos)?;
                if length > (buf.len() - pos) as u64 {
                    return Err(BugleysError::boom(400, "truncated field in protobuf data"));
                }
                let length = length as usize;
                fields.push(WireField {
                    field,
                    wire_type,
                    value: WireValue::Bytes(&buf[pos..pos + length]),
                });
                pos += length;
            }
            5 => {
                if pos + 4 > buf.len() {
                    return Err(BugleysError::boom(400, "truncated field in protobuf data"));
                }
                pos += 4;
            }
            _ => {
                return Err(BugleysError::boom(
                    400,
                    format!("unsupported wire type {wire_type} in protobuf data"),
                ));
            }
        }
    }

    Ok(fields)
}
