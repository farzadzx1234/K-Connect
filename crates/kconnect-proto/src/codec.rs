use crate::error::ProtoError;

/// Maximum length for standard string fields in protocol messages (64 KiB).
pub const MAX_PROTOCOL_STRING_BYTES: usize = 64 * 1024;

/// Bounded big-endian binary writer.
#[derive(Debug, Default)]
pub struct BinWriter {
    buf: Vec<u8>,
}

impl BinWriter {
    #[must_use]
    pub fn with_capacity(cap: usize) -> Self {
        Self {
            buf: Vec::with_capacity(cap),
        }
    }

    #[must_use]
    pub fn into_vec(self) -> Vec<u8> {
        self.buf
    }

    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.buf
    }

    pub fn write_u8(&mut self, v: u8) {
        self.buf.push(v);
    }

    pub fn write_bool(&mut self, v: bool) {
        self.buf.push(u8::from(v));
    }

    pub fn write_u16(&mut self, v: u16) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u32(&mut self, v: u32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_i32(&mut self, v: i32) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_u64(&mut self, v: u64) {
        self.buf.extend_from_slice(&v.to_be_bytes());
    }

    pub fn write_f32(&mut self, v: f32) {
        self.buf.extend_from_slice(&v.to_bits().to_be_bytes());
    }

    pub fn write_fixed(&mut self, bytes: &[u8]) {
        self.buf.extend_from_slice(bytes);
    }

    pub fn write_bytes(&mut self, bytes: &[u8]) -> Result<(), ProtoError> {
        let len = u32::try_from(bytes.len())
            .map_err(|_| ProtoError::MalformedPayload("byte slice exceeds u32::MAX"))?;
        self.write_u32(len);
        self.buf.extend_from_slice(bytes);
        Ok(())
    }

    pub fn write_str(&mut self, s: &str) -> Result<(), ProtoError> {
        self.write_bytes(s.as_bytes())
    }

    pub fn write_opt_str(&mut self, s: Option<&str>) -> Result<(), ProtoError> {
        match s {
            Some(val) => {
                self.write_bool(true);
                self.write_str(val)
            }
            None => {
                self.write_bool(false);
                Ok(())
            }
        }
    }
}

/// Bounded big-endian binary reader.
///
/// Always checks declared lengths against both `max_len` AND `remaining()` before allocating.
pub struct BinReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> BinReader<'a> {
    #[must_use]
    pub const fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    #[must_use]
    pub const fn remaining(&self) -> usize {
        self.buf.len().saturating_sub(self.pos)
    }

    pub fn finish(&self) -> Result<(), ProtoError> {
        let rem = self.remaining();
        if rem != 0 {
            return Err(ProtoError::TrailingBytes(rem));
        }
        Ok(())
    }

    pub fn read_slice(&mut self, len: usize) -> Result<&'a [u8], ProtoError> {
        if len > self.remaining() {
            return Err(ProtoError::MalformedPayload("unexpected EOF"));
        }
        let end = self.pos + len;
        let out = &self.buf[self.pos..end];
        self.pos = end;
        Ok(out)
    }

    pub fn read_array<const N: usize>(&mut self) -> Result<[u8; N], ProtoError> {
        let slice = self.read_slice(N)?;
        let mut arr = [0u8; N];
        arr.copy_from_slice(slice);
        Ok(arr)
    }

    pub fn read_u8(&mut self) -> Result<u8, ProtoError> {
        let [b] = self.read_array::<1>()?;
        Ok(b)
    }

    pub fn read_bool(&mut self) -> Result<bool, ProtoError> {
        match self.read_u8()? {
            0 => Ok(false),
            1 => Ok(true),
            _ => Err(ProtoError::MalformedPayload("invalid boolean byte")),
        }
    }

    pub fn read_u16(&mut self) -> Result<u16, ProtoError> {
        Ok(u16::from_be_bytes(self.read_array::<2>()?))
    }

    pub fn read_u32(&mut self) -> Result<u32, ProtoError> {
        Ok(u32::from_be_bytes(self.read_array::<4>()?))
    }

    pub fn read_i32(&mut self) -> Result<i32, ProtoError> {
        Ok(i32::from_be_bytes(self.read_array::<4>()?))
    }

    pub fn read_u64(&mut self) -> Result<u64, ProtoError> {
        Ok(u64::from_be_bytes(self.read_array::<8>()?))
    }

    pub fn read_f32(&mut self) -> Result<f32, ProtoError> {
        Ok(f32::from_bits(self.read_u32()?))
    }

    pub fn read_bytes(&mut self, max_len: usize) -> Result<Vec<u8>, ProtoError> {
        let raw_len = self.read_u32()? as usize;
        if raw_len > max_len {
            return Err(ProtoError::FrameTooLarge {
                len: raw_len,
                max: max_len,
            });
        }
        if raw_len > self.remaining() {
            return Err(ProtoError::MalformedPayload("length exceeds remaining frame"));
        }
        Ok(self.read_slice(raw_len)?.to_vec())
    }

    pub fn read_str(&mut self, max_len: usize) -> Result<String, ProtoError> {
        let bytes = self.read_bytes(max_len)?;
        String::from_utf8(bytes).map_err(|_| ProtoError::MalformedPayload("invalid UTF-8"))
    }

    pub fn read_opt_str(&mut self, max_len: usize) -> Result<Option<String>, ProtoError> {
        if self.read_bool()? {
            Ok(Some(self.read_str(max_len)?))
        } else {
            Ok(None)
        }
    }

    pub fn read_count(&mut self, max_count: usize) -> Result<usize, ProtoError> {
        let count = self.read_u32()? as usize;
        if count > max_count {
            return Err(ProtoError::MalformedPayload("collection count exceeds limit"));
        }
        Ok(count)
    }
}
