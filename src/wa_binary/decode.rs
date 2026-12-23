use crate::error::{BugleysError, Result};
use crate::wa_binary::constants::{tags, WAP_DICT};
use crate::wa_binary::jid_utils::{jid_encode, WaJidDomains};
use crate::wa_binary::types::{BinaryNode, BinaryNodeAttrs, BinaryNodeContent};
use flate2::read::ZlibDecoder;
use std::io::Read;

/// Strips the leading compression flag byte and zlib-inflates if bit `0x02` is set.
pub fn decompressing_if_required(buffer: &[u8]) -> Result<Vec<u8>> {
    if buffer.is_empty() {
        return Err(BugleysError::Binary("end of stream".to_string()));
    }
    if (buffer[0] & 2) != 0 {
        let mut decoder = ZlibDecoder::new(&buffer[1..]);
        let mut out = Vec::new();
        decoder
            .read_to_end(&mut out)
            .map_err(|e| BugleysError::Binary(format!("zlib inflate failed: {e}")))?;
        Ok(out)
    } else {
        Ok(buffer[1..].to_vec())
    }
}

struct Reader<'a> {
    buf: &'a [u8],
    index: usize,
    depth: usize,
}

impl<'a> Reader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            index: 0,
            depth: 0,
        }
    }

    fn check_eos(&self, len: usize) -> Result<()> {
        if len > self.buf.len() - self.index {
            return Err(BugleysError::Binary("end of stream".to_string()));
        }
        Ok(())
    }

    fn read_byte(&mut self) -> Result<u8> {
        self.check_eos(1)?;
        let b = self.buf[self.index];
        self.index += 1;
        Ok(b)
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8]> {
        self.check_eos(n)?;
        let slice = &self.buf[self.index..self.index + n];
        self.index += n;
        Ok(slice)
    }

    fn read_string_from_chars(&mut self, len: usize) -> Result<String> {
        let bytes = self.read_bytes(len)?;
        Ok(String::from_utf8_lossy(bytes).into_owned())
    }

    fn read_int(&mut self, n: usize) -> Result<u32> {
        self.check_eos(n)?;
        let mut val = 0u32;
        for _ in 0..n {
            val = (val << 8) | u32::from(self.read_byte()?);
        }
        Ok(val)
    }

    fn read_int20(&mut self) -> Result<usize> {
        self.check_eos(3)?;
        let b0 = usize::from(self.read_byte()? & 0x0f);
        let b1 = usize::from(self.read_byte()?);
        let b2 = usize::from(self.read_byte()?);
        Ok((b0 << 16) + (b1 << 8) + b2)
    }

    fn unpack_hex(value: u8) -> Result<char> {
        if value < 10 {
            Ok((b'0' + value) as char)
        } else if value < 16 {
            Ok((b'A' + value - 10) as char)
        } else {
            Err(BugleysError::Binary(format!("invalid hex: {value}")))
        }
    }

    fn unpack_nibble(value: u8) -> Result<char> {
        match value {
            0..=9 => Ok((b'0' + value) as char),
            10 => Ok('-'),
            11 => Ok('.'),
            15 => Ok('\0'),
            _ => Err(BugleysError::Binary(format!("invalid nibble: {value}"))),
        }
    }

    fn read_packed8(&mut self, tag: u8) -> Result<String> {
        let start_byte = self.read_byte()?;
        let count = usize::from(start_byte & 127);
        let mut value = String::with_capacity(count * 2);
        for _ in 0..count {
            let cur = self.read_byte()?;
            let hi = (cur & 0xf0) >> 4;
            let lo = cur & 0x0f;
            if tag == tags::NIBBLE_8 {
                value.push(Self::unpack_nibble(hi)?);
                value.push(Self::unpack_nibble(lo)?);
            } else if tag == tags::HEX_8 {
                value.push(Self::unpack_hex(hi)?);
                value.push(Self::unpack_hex(lo)?);
            } else {
                return Err(BugleysError::Binary(format!("unknown tag: {tag}")));
            }
        }
        if (start_byte >> 7) != 0 {
            value.pop();
        }
        Ok(value)
    }

    fn is_list_tag(tag: u8) -> bool {
        matches!(tag, tags::LIST_EMPTY | tags::LIST_8 | tags::LIST_16)
    }

    fn read_list_size(&mut self, tag: u8) -> Result<usize> {
        match tag {
            tags::LIST_EMPTY => Ok(0),
            tags::LIST_8 => Ok(usize::from(self.read_byte()?)),
            tags::LIST_16 => Ok(self.read_int(2)? as usize),
            _ => Err(BugleysError::Binary(format!(
                "invalid tag for list size: {tag}"
            ))),
        }
    }

    fn get_token_double(index1: usize, index2: usize) -> Result<String> {
        let dict = WAP_DICT
            .double_byte_tokens
            .get(index1)
            .ok_or_else(|| BugleysError::Binary(format!("Invalid double token dict ({index1})")))?;
        let value = dict
            .get(index2)
            .ok_or_else(|| BugleysError::Binary(format!("Invalid double token ({index2})")))?;
        Ok((*value).to_string())
    }

    fn read_jid_pair(&mut self) -> Result<String> {
        let i_tag = self.read_byte()?;
        let i = self.read_string(i_tag)?;
        let j_tag = self.read_byte()?;
        let j = self.read_string(j_tag)?;
        if !j.is_empty() {
            Ok(format!("{i}@{j}"))
        } else {
            Err(BugleysError::Binary(format!("invalid jid pair: {i}, {j}")))
        }
    }

    fn read_ad_jid(&mut self) -> Result<String> {
        let domain_type = self.read_byte()?;
        let device = u16::from(self.read_byte()?);
        let user_tag = self.read_byte()?;
        let user = self.read_string(user_tag)?;
        let server = if domain_type == WaJidDomains::Lid as u8 {
            "lid"
        } else if domain_type == WaJidDomains::Hosted as u8 {
            "hosted"
        } else if domain_type == WaJidDomains::HostedLid as u8 {
            "hosted.lid"
        } else {
            "s.whatsapp.net"
        };
        Ok(jid_encode(&user, server, Some(device), None))
    }

    fn read_fb_jid(&mut self) -> Result<String> {
        let user_tag = self.read_byte()?;
        let user = self.read_string(user_tag)?;
        let device = self.read_int(2)?;
        let server_tag = self.read_byte()?;
        let server = self.read_string(server_tag)?;
        Ok(format!("{user}:{device}@{server}"))
    }

    fn read_interop_jid(&mut self) -> Result<String> {
        let user_tag = self.read_byte()?;
        let user = self.read_string(user_tag)?;
        let device = self.read_int(2)?;
        let integrator = self.read_int(2)?;
        let before = self.index;
        let server = match self.read_byte().and_then(|t| self.read_string(t)) {
            Ok(s) => s,
            Err(_) => {
                self.index = before;
                "interop".to_string()
            }
        };
        Ok(format!("{integrator}-{user}:{device}@{server}"))
    }

    fn read_string(&mut self, tag: u8) -> Result<String> {
        if self.depth >= 80 {
            return Err(BugleysError::Binary("JID nesting limit exceeded".into()));
        }
        self.depth += 1;
        let result = self.read_string_inner(tag);
        self.depth -= 1;
        result
    }

    fn read_string_inner(&mut self, tag: u8) -> Result<String> {
        if tag >= 1 && (tag as usize) < WAP_DICT.single_byte_tokens.len() {
            return Ok(WAP_DICT.single_byte_tokens[tag as usize].clone());
        }
        match tag {
            tags::DICTIONARY_0..=tags::DICTIONARY_3 => {
                let idx2 = usize::from(self.read_byte()?);
                Self::get_token_double(usize::from(tag - tags::DICTIONARY_0), idx2)
            }
            tags::LIST_EMPTY => Ok(String::new()),
            tags::BINARY_8 => {
                let len = usize::from(self.read_byte()?);
                self.read_string_from_chars(len)
            }
            tags::BINARY_20 => {
                let len = self.read_int20()?;
                self.read_string_from_chars(len)
            }
            tags::BINARY_32 => {
                let len = self.read_int(4)? as usize;
                self.read_string_from_chars(len)
            }
            tags::JID_PAIR => self.read_jid_pair(),
            tags::FB_JID => self.read_fb_jid(),
            tags::INTEROP_JID => self.read_interop_jid(),
            tags::AD_JID => self.read_ad_jid(),
            tags::HEX_8 | tags::NIBBLE_8 => self.read_packed8(tag),
            _ => Err(BugleysError::Binary(format!(
                "invalid string with tag: {tag}"
            ))),
        }
    }

    fn read_list(&mut self, tag: u8) -> Result<Vec<BinaryNode>> {
        let size = self.read_list_size(tag)?;
        self.check_eos(size)?;
        let mut items = Vec::with_capacity(size);
        for _ in 0..size {
            items.push(self.read_node()?);
        }
        Ok(items)
    }

    fn read_content(&mut self) -> Result<BinaryNodeContent> {
        let tag = self.read_byte()?;
        if Self::is_list_tag(tag) {
            return Ok(BinaryNodeContent::Nodes(self.read_list(tag)?));
        }
        match tag {
            tags::BINARY_8 => {
                let len = usize::from(self.read_byte()?);
                Ok(BinaryNodeContent::Bytes(self.read_bytes(len)?.to_vec()))
            }
            tags::BINARY_20 => {
                let len = self.read_int20()?;
                Ok(BinaryNodeContent::Bytes(self.read_bytes(len)?.to_vec()))
            }
            tags::BINARY_32 => {
                let len = self.read_int(4)? as usize;
                Ok(BinaryNodeContent::Bytes(self.read_bytes(len)?.to_vec()))
            }
            _ => Ok(BinaryNodeContent::String(self.read_string(tag)?)),
        }
    }

    fn read_node(&mut self) -> Result<BinaryNode> {
        if self.depth >= 64 {
            return Err(BugleysError::Binary(
                "Binary node nesting exceeds 64 levels".into(),
            ));
        }
        self.depth += 1;
        let result = self.read_node_inner();
        self.depth -= 1;
        result
    }

    fn read_node_inner(&mut self) -> Result<BinaryNode> {
        let list_tag = self.read_byte()?;
        let list_size = self.read_list_size(list_tag)?;
        let tag_byte = self.read_byte()?;
        let tag = self.read_string(tag_byte)?;
        if list_size == 0 || tag.is_empty() {
            return Err(BugleysError::Binary("invalid node".to_string()));
        }
        let mut attrs = BinaryNodeAttrs::new();
        let attrs_len = (list_size - 1) >> 1;
        for _ in 0..attrs_len {
            let k_tag = self.read_byte()?;
            let key = self.read_string(k_tag)?;
            let v_tag = self.read_byte()?;
            let val = self.read_string(v_tag)?;
            attrs.insert(key, val);
        }
        let content = if list_size % 2 == 0 {
            Some(self.read_content()?)
        } else {
            None
        };
        Ok(BinaryNode {
            tag,
            attrs,
            content,
        })
    }
}

pub fn decode_decompressed_binary_node(buffer: &[u8]) -> Result<BinaryNode> {
    let mut reader = Reader::new(buffer);
    reader.read_node()
}

pub fn decode_binary_node(buffer: &[u8]) -> Result<BinaryNode> {
    let decomp = decompressing_if_required(buffer)?;
    decode_decompressed_binary_node(&decomp)
}
