use crate::error::{BugleysError, Result};
use serde_json::{Map, Value};

pub const FLAG_INLINE_EVERYTHING: u8 = 0x01;
pub const FLAG_SELF_DESCRIBING: u8 = 0x02;
pub const FLAG_OUT_OF_BAND_FIELD_ERRORS: u8 = 0x04;
pub const FLAG_SELF_DESCRIBING_ERRORS: u8 = 0x08;
pub const FLAG_NULL_TERMINATED_STRINGS: u8 = 0x10;
pub const FLAG_NO_DEDUPLICATION: u8 = 0x20;
pub const FLAG_HAS_USER_FLAGS: u8 = 0x40;
pub const FLAG_HEADER_CONTINUATION: u8 = 0x80;

pub const LABEL_NON_NULL: i64 = 0;
pub const LABEL_NULL: i64 = -1;
pub const LABEL_ABSENT: i64 = -2;
pub const LABEL_ERROR: i64 = -3;
pub const BACKREF_BASE: i64 = -4;

/// Tracks deduplicated Argo block string/bytes entries by backref index (`BACKREF_BASE - idx`).
#[derive(Debug, Default, Clone)]
pub struct ArgoBlockTable {
    entries: Vec<Vec<u8>>,
}

impl ArgoBlockTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn push(&mut self, bytes: Vec<u8>) -> i64 {
        let idx = self.entries.len() as i64;
        self.entries.push(bytes);
        BACKREF_BASE - idx
    }

    pub fn resolve(&self, label: i64) -> Option<&[u8]> {
        if label > BACKREF_BASE {
            return None;
        }
        let idx = (BACKREF_BASE - label) as usize;
        self.entries.get(idx).map(Vec::as_slice)
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

pub const DESC_NULL: i64 = -1;
pub const DESC_FALSE: i64 = 0;
pub const DESC_TRUE: i64 = 1;
pub const DESC_OBJECT: i64 = 2;
pub const DESC_LIST: i64 = 3;
pub const DESC_STRING: i64 = 4;
pub const DESC_BYTES: i64 = 5;
pub const DESC_INT: i64 = 6;
pub const DESC_FLOAT: i64 = 7;

const MAX_VARINT_BYTES: usize = 8;
const MAX_NESTING_DEPTH: usize = 64;

/// Returns true if the payload looks like a binary Argo MEX reply rather than JSON.
pub fn is_binary_argo_payload(bytes: &[u8]) -> bool {
    if bytes.is_empty() {
        return false;
    }
    let first = bytes[0];
    !(first == b'{' || first == b'[' || first.is_ascii_whitespace())
}

#[derive(Debug, Clone)]
pub struct ArgoHeader {
    pub flags: u8,
    pub inline_everything: bool,
    pub self_describing: bool,
    pub out_of_band_field_errors: bool,
    pub self_describing_errors: bool,
    pub null_terminated_strings: bool,
    pub no_deduplication: bool,
    pub has_user_flags: bool,
}

impl ArgoHeader {
    pub fn from_byte(b: u8) -> Self {
        Self {
            flags: b & 0x7f,
            inline_everything: (b & FLAG_INLINE_EVERYTHING) != 0,
            self_describing: (b & FLAG_SELF_DESCRIBING) != 0,
            out_of_band_field_errors: (b & FLAG_OUT_OF_BAND_FIELD_ERRORS) != 0,
            self_describing_errors: (b & FLAG_SELF_DESCRIBING_ERRORS) != 0,
            null_terminated_strings: (b & FLAG_NULL_TERMINATED_STRINGS) != 0,
            no_deduplication: (b & FLAG_NO_DEDUPLICATION) != 0,
            has_user_flags: (b & FLAG_HAS_USER_FLAGS) != 0,
        }
    }
}

pub struct ArgoReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> ArgoReader<'a> {
    pub fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    pub fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn read_byte(&mut self) -> Result<u8> {
        if self.pos >= self.buf.len() {
            return Err(BugleysError::Binary(
                "argo: unexpected end of buffer".to_string(),
            ));
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Ok(b)
    }

    pub fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        if n > self.remaining() {
            return Err(BugleysError::Binary(format!(
                "argo: read {n} byte(s) past end of buffer ({} left)",
                self.remaining()
            )));
        }
        let slice = &self.buf[self.pos..self.pos + n];
        self.pos += n;
        Ok(slice)
    }

    pub fn read_uvarint(&mut self) -> Result<u64> {
        let mut value = 0u64;
        let mut shift = 0u32;
        for _ in 0..MAX_VARINT_BYTES {
            let b = self.read_byte()?;
            value |= u64::from(b & 0x7f) << shift;
            if (b & 0x80) == 0 {
                return Ok(value);
            }
            shift += 7;
        }
        Err(BugleysError::Binary("argo: varint too long".to_string()))
    }

    /// ZigZag-decoded signed Argo label.
    pub fn read_label(&mut self) -> Result<i64> {
        let z = self.read_uvarint()?;
        Ok(if z % 2 == 0 {
            (z / 2) as i64
        } else {
            -(z.div_ceil(2) as i64)
        })
    }

    pub fn read_f64(&mut self) -> Result<f64> {
        let b = self.read_bytes(8)?;
        Ok(f64::from_le_bytes(b.try_into().expect("8 bytes")))
    }

    pub fn read_string(&mut self, null_terminated: bool) -> Result<String> {
        if null_terminated {
            let start = self.pos;
            while self.pos < self.buf.len() && self.buf[self.pos] != 0 {
                self.pos += 1;
            }
            if self.pos >= self.buf.len() {
                return Err(BugleysError::Binary(
                    "argo: unterminated string".to_string(),
                ));
            }
            let s = String::from_utf8_lossy(&self.buf[start..self.pos]).into_owned();
            self.pos += 1; // consume NUL
            Ok(s)
        } else {
            let len = self.read_uvarint()? as usize;
            let bytes = self.read_bytes(len)?;
            Ok(String::from_utf8_lossy(bytes).into_owned())
        }
    }

    pub fn read_header(&mut self) -> Result<ArgoHeader> {
        let first = self.read_byte()?;
        let header = ArgoHeader::from_byte(first);
        if (first & FLAG_HEADER_CONTINUATION) != 0 {
            while (self.read_byte()? & FLAG_HEADER_CONTINUATION) != 0 {}
        }
        if header.has_user_flags {
            while (self.read_byte()? & 0x80) != 0 {}
        }
        Ok(header)
    }

    /// Recursively decodes a self-describing Argo value (`null`, `bool`, `int`, `float`, `string`, `bytes`, `list`, `object`).
    pub fn read_self_describing_value(
        &mut self,
        null_terminated: bool,
        depth: usize,
    ) -> Result<Value> {
        if depth > MAX_NESTING_DEPTH {
            return Err(BugleysError::Binary(
                "argo: maximum nesting depth exceeded".to_string(),
            ));
        }
        let desc = self.read_label()?;
        match desc {
            DESC_NULL => Ok(Value::Null),
            DESC_FALSE => Ok(Value::Bool(false)),
            DESC_TRUE => Ok(Value::Bool(true)),
            DESC_INT => Ok(Value::from(self.read_label()?)),
            DESC_FLOAT => {
                let f = self.read_f64()?;
                Ok(serde_json::Number::from_f64(f)
                    .map(Value::Number)
                    .unwrap_or(Value::Null))
            }
            DESC_STRING => Ok(Value::String(self.read_string(null_terminated)?)),
            DESC_BYTES => {
                let len = self.read_uvarint()? as usize;
                let bytes = self.read_bytes(len)?;
                Ok(Value::String(hex::encode(bytes)))
            }
            DESC_LIST => {
                let len = self.read_uvarint()? as usize;
                let mut items = Vec::with_capacity(len.min(1024));
                for _ in 0..len {
                    items.push(self.read_self_describing_value(null_terminated, depth + 1)?);
                }
                Ok(Value::Array(items))
            }
            DESC_OBJECT => {
                let len = self.read_uvarint()? as usize;
                let mut obj = Map::with_capacity(len.min(1024));
                for _ in 0..len {
                    let key = self.read_string(null_terminated)?;
                    let val = self.read_self_describing_value(null_terminated, depth + 1)?;
                    obj.insert(key, val);
                }
                Ok(Value::Object(obj))
            }
            other => Err(BugleysError::Binary(format!(
                "argo: unsupported self-describing marker {other}"
            ))),
        }
    }
}

#[derive(Debug, Clone)]
pub struct MexArgoEnvelope {
    pub header: ArgoHeader,
    pub has_envelope: bool,
    pub data: Value,
    pub errors: Vec<Value>,
}

/// Decodes an Argo binary MEX payload (header + self-describing core value when `FLAG_SELF_DESCRIBING` is set).
pub fn decode_mex_argo(bytes: &[u8]) -> Result<MexArgoEnvelope> {
    let mut reader = ArgoReader::new(bytes);
    let header = reader.read_header()?;
    let has_envelope = reader.remaining() > 0;
    let mut data = Value::Null;
    let mut errors = Vec::new();

    if has_envelope && header.self_describing {
        let root = reader.read_self_describing_value(header.null_terminated_strings, 0)?;
        if let Value::Object(mut map) = root {
            if let Some(d) = map.remove("data") {
                data = d;
            } else {
                data = Value::Object(map.clone());
            }
            if let Some(Value::Array(errs)) = map.remove("errors") {
                errors = errs;
            }
        } else {
            data = root;
        }
    }

    Ok(MexArgoEnvelope {
        header,
        has_envelope,
        data,
        errors,
    })
}
