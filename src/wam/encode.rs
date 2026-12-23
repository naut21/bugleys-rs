use crate::error::{BugleysError, Result};
use crate::wam::binary_info::{BinaryInfo, WamValue};
use crate::wam::constants::{
    FLAG_BYTE, FLAG_EVENT, FLAG_EXTENDED, FLAG_FIELD, FLAG_GLOBAL, WAM_CONSTANTS,
};

fn serialize_header(out: &mut Vec<u8>, key: u16, flag: u8) {
    if key < 256 {
        out.push(flag);
        out.push(key as u8);
    } else {
        out.push(flag | FLAG_BYTE);
        out.extend_from_slice(&key.to_le_bytes());
    }
}

fn serialize_data(out: &mut Vec<u8>, key: u16, value: &WamValue, flag: u8) -> Result<()> {
    match value {
        WamValue::Null => {
            if flag == FLAG_GLOBAL {
                serialize_header(out, key, flag);
                return Ok(());
            }
            Err(BugleysError::InvalidArgument(format!(
                "null value not allowed for non-global WAM key {key}"
            )))
        }
        WamValue::Bool(b) => {
            let v = if *b { 1i64 } else { 0i64 };
            serialize_data(out, key, &WamValue::Int(v), flag)
        }
        WamValue::Int(v) => {
            let v = *v;
            if v == 0 || v == 1 {
                serialize_header(out, key, flag | (((v + 1) as u8) << 4));
            } else if (-128..128).contains(&v) {
                serialize_header(out, key, flag | (3 << 4));
                out.push(v as i8 as u8);
            } else if (-32768..32768).contains(&v) {
                serialize_header(out, key, flag | (4 << 4));
                out.extend_from_slice(&(v as i16).to_le_bytes());
            } else if (-2_147_483_648..2_147_483_648).contains(&v) {
                serialize_header(out, key, flag | (5 << 4));
                out.extend_from_slice(&(v as i32).to_le_bytes());
            } else {
                serialize_header(out, key, flag | (7 << 4));
                out.extend_from_slice(&(v as f64).to_le_bytes());
            }
            Ok(())
        }
        WamValue::Float(f) => {
            serialize_header(out, key, flag | (7 << 4));
            out.extend_from_slice(&f.to_le_bytes());
            Ok(())
        }
        WamValue::String(s) => {
            let bytes = s.as_bytes();
            let len = bytes.len();
            if len < 256 {
                serialize_header(out, key, flag | (8 << 4));
                out.push(len as u8);
            } else if len < 65536 {
                serialize_header(out, key, flag | (9 << 4));
                out.extend_from_slice(&(len as u16).to_le_bytes());
            } else {
                serialize_header(out, key, flag | (10 << 4));
                out.extend_from_slice(&(len as u32).to_le_bytes());
            }
            out.extend_from_slice(bytes);
            Ok(())
        }
    }
}

fn encode_wam_header(out: &mut Vec<u8>, binary_info: &BinaryInfo) {
    out.extend_from_slice(b"WAM");
    out.push(binary_info.protocol_version);
    out.push(1); // random flag
    out.extend_from_slice(&binary_info.sequence.to_be_bytes());
    out.push(0); // regular channel
}

/// Encodes a [`BinaryInfo`] payload into the WhatsApp Web WAM binary format.
pub fn encode_wam(binary_info: &BinaryInfo) -> Result<Vec<u8>> {
    let mut out = Vec::with_capacity(64);
    encode_wam_header(&mut out, binary_info);

    for entry in &binary_info.events {
        for (key, value) in &entry.payload.globals {
            let g = WAM_CONSTANTS.globals.get(key).ok_or_else(|| {
                BugleysError::InvalidArgument(format!("unknown WAM global: {key}"))
            })?;
            serialize_data(&mut out, g.id, value, FLAG_GLOBAL)?;
        }

        let event_def = WAM_CONSTANTS.events.get(&entry.name).ok_or_else(|| {
            BugleysError::InvalidArgument(format!("unknown WAM event: {}", entry.name))
        })?;

        let props: Vec<(&String, &WamValue)> = entry.payload.props.iter().collect();
        let any_non_null = props.iter().any(|(_, v)| !matches!(v, WamValue::Null));
        let event_flag = if any_non_null {
            FLAG_EVENT
        } else {
            FLAG_EVENT | FLAG_EXTENDED
        };
        serialize_data(
            &mut out,
            event_def.id,
            &WamValue::Int(-event_def.weight),
            event_flag,
        )?;

        for (i, (key, value)) in props.iter().enumerate() {
            let prop_id = *event_def.props.get(*key).ok_or_else(|| {
                BugleysError::InvalidArgument(format!(
                    "unknown WAM property '{key}' for event '{}'",
                    entry.name
                ))
            })?;
            let extended = i < props.len() - 1;
            let field_flag = if extended {
                FLAG_EVENT
            } else {
                FLAG_FIELD | FLAG_EXTENDED
            };
            serialize_data(&mut out, prop_id, value, field_flag)?;
        }
    }

    Ok(out)
}
