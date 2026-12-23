use crate::error::Result;
use crate::utils::crypto::hkdf;

pub const LT_HASH_SIZE: usize = 128;

/// LT Hash is a summation-based homomorphic hash over 16-bit little-endian lanes
/// derived via HKDF-SHA256. Adding/subtracting mutations yields the same digest
/// as applying them sequentially.
#[derive(Debug, Clone)]
pub struct LtHashAntiTampering {
    salt: Vec<u8>,
}

impl LtHashAntiTampering {
    pub fn new(salt: impl Into<Vec<u8>>) -> Self {
        Self { salt: salt.into() }
    }

    pub fn anti_tampering() -> Self {
        Self::new(b"WhatsApp Patch Integrity".to_vec())
    }

    pub fn add(&self, e: &[u8], items: &[Vec<u8>]) -> Result<Vec<u8>> {
        self.add_then_subtract(e, items, &[])
    }

    pub fn subtract(&self, e: &[u8], items: &[Vec<u8>]) -> Result<Vec<u8>> {
        self.add_then_subtract(e, &[], items)
    }

    pub fn subtract_then_add(
        &self,
        e: &[u8],
        subtract: &[Vec<u8>],
        add: &[Vec<u8>],
    ) -> Result<Vec<u8>> {
        self.add_then_subtract(e, add, subtract)
    }

    pub fn add_then_subtract(
        &self,
        initial: &[u8],
        add: &[Vec<u8>],
        subtract: &[Vec<u8>],
    ) -> Result<Vec<u8>> {
        let mut acc = if initial.len() == LT_HASH_SIZE {
            initial.to_vec()
        } else {
            let mut v = vec![0u8; LT_HASH_SIZE];
            let copy_len = initial.len().min(LT_HASH_SIZE);
            v[..copy_len].copy_from_slice(&initial[..copy_len]);
            v
        };

        for item in subtract {
            let expanded = hkdf(item, LT_HASH_SIZE, &[], &self.salt)?;
            perform_pointwise(&mut acc, &expanded, false);
        }
        for item in add {
            let expanded = hkdf(item, LT_HASH_SIZE, &[], &self.salt)?;
            perform_pointwise(&mut acc, &expanded, true);
        }
        Ok(acc)
    }
}

fn perform_pointwise(target: &mut [u8], operand: &[u8], is_add: bool) {
    for (t_chunk, o_chunk) in target
        .as_chunks_mut::<2>()
        .0
        .iter_mut()
        .zip(operand.as_chunks::<2>().0)
    {
        let a = u16::from_le_bytes([t_chunk[0], t_chunk[1]]);
        let b = u16::from_le_bytes([o_chunk[0], o_chunk[1]]);
        let res = if is_add {
            a.wrapping_add(b)
        } else {
            a.wrapping_sub(b)
        };
        let bytes = res.to_le_bytes();
        t_chunk[0] = bytes[0];
        t_chunk[1] = bytes[1];
    }
}
