//! Minimal owned CBOR value tree for inspecting CTAP2 responses.
//!
//! Built on the reader from `librekey-core`; mirrors the helper the LibreKey
//! host simulator uses for its own tests.

use librekey_core::cbor::{Error as CborError, Len, Reader, Writer};

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Uint(u64),
    Int(i64),
    Bytes(Vec<u8>),
    Text(String),
    Array(Vec<Value>),
    Map(Vec<(Value, Value)>),
    Bool(bool),
    Null,
}

impl Value {
    /// Parse exactly one CBOR item.
    pub fn parse(data: &[u8]) -> Result<Value, CborError> {
        let (v, used) = Self::parse_prefix(data)?;
        if used != data.len() {
            return Err(CborError::Invalid);
        }
        Ok(v)
    }

    /// Parse one CBOR item and return it together with the number of bytes
    /// consumed.
    pub fn parse_prefix(data: &[u8]) -> Result<(Value, usize), CborError> {
        let mut r = Reader::new(data);
        let v = Self::read(&mut r)?;
        Ok((v, r.offset()))
    }

    fn read(r: &mut Reader<'_>) -> Result<Value, CborError> {
        let t = r.peek_type()?;
        match t.major {
            0 => Ok(Value::Uint(r.read_uint()?)),
            1 => Ok(Value::Int(r.read_int()?)),
            2 => Ok(Value::Bytes(r.read_bytes()?.to_vec())),
            3 => Ok(Value::Text(r.read_text()?.to_string())),
            4 => {
                let len = r.read_array_len()?;
                let mut items = Vec::new();
                match len {
                    Len::Def(n) => {
                        for _ in 0..n {
                            items.push(Self::read(r)?);
                        }
                    }
                    Len::Indef => {
                        while !r.is_break() {
                            items.push(Self::read(r)?);
                        }
                        r.read_break()?;
                    }
                }
                Ok(Value::Array(items))
            }
            5 => {
                let len = r.read_map_len()?;
                let mut items = Vec::new();
                match len {
                    Len::Def(n) => {
                        for _ in 0..n {
                            let k = Self::read(r)?;
                            let v = Self::read(r)?;
                            items.push((k, v));
                        }
                    }
                    Len::Indef => {
                        while !r.is_break() {
                            let k = Self::read(r)?;
                            let v = Self::read(r)?;
                            items.push((k, v));
                        }
                        r.read_break()?;
                    }
                }
                Ok(Value::Map(items))
            }
            6 => {
                let _tag = r.read_type()?;
                Self::read(r)
            }
            7 => {
                let t = r.read_type()?;
                Ok(match t.arg {
                    20 => Value::Bool(false),
                    21 => Value::Bool(true),
                    _ => Value::Null,
                })
            }
            _ => Err(CborError::Invalid),
        }
    }

    /// Look up an integer key in a map.
    pub fn get(&self, key: i64) -> Option<&Value> {
        let Value::Map(items) = self else {
            return None;
        };
        items.iter().find_map(|(k, v)| match k {
            Value::Uint(u) if *u as i64 == key => Some(v),
            Value::Int(i) if *i == key => Some(v),
            _ => None,
        })
    }

    /// Look up a text key in a map.
    pub fn get_text(&self, key: &str) -> Option<&Value> {
        let Value::Map(items) = self else {
            return None;
        };
        items.iter().find_map(|(k, v)| match k {
            Value::Text(s) if s == key => Some(v),
            _ => None,
        })
    }

    pub fn as_u64(&self) -> Option<u64> {
        match self {
            Value::Uint(u) => Some(*u),
            Value::Int(i) if *i >= 0 => Some(*i as u64),
            _ => None,
        }
    }

    pub fn as_i64(&self) -> Option<i64> {
        match self {
            Value::Uint(u) if *u <= i64::MAX as u64 => Some(*u as i64),
            Value::Int(i) => Some(*i),
            _ => None,
        }
    }

    pub fn as_bytes(&self) -> Option<&[u8]> {
        match self {
            Value::Bytes(b) => Some(b),
            _ => None,
        }
    }

    pub fn as_text(&self) -> Option<&str> {
        match self {
            Value::Text(s) => Some(s),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Value::Bool(b) => Some(*b),
            _ => None,
        }
    }

    pub fn as_array(&self) -> Option<&[Value]> {
        match self {
            Value::Array(a) => Some(a),
            _ => None,
        }
    }
}
impl Value {
    /// Encode this value tree as CBOR (definite-length maps/arrays).
    pub fn write_cbor(&self, w: &mut Writer<'_>) -> Result<(), CborError> {
        match self {
            Value::Uint(v) => w.uint(*v),
            Value::Int(v) => w.int(*v),
            Value::Bytes(bytes) => w.bytes(bytes),
            Value::Text(text) => w.text(text),
            Value::Array(items) => {
                w.array(items.len())?;
                for item in items {
                    item.write_cbor(w)?;
                }
                Ok(())
            }
            Value::Map(items) => {
                w.map(items.len())?;
                for (key, value) in items {
                    key.write_cbor(w)?;
                    value.write_cbor(w)?;
                }
                Ok(())
            }
            Value::Bool(value) => w.bool(*value),
            Value::Null => w.null(),
        }
    }
}
