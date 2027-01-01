//! Values that must never be printed.
//!
//! A [`Secret`] holds a credential. It has no `Display`, its `Debug` prints a fixed
//! marker, it does not implement `Serialize`, and it is wiped when dropped. The only
//! way to the bytes is [`Secret::expose`], so every use is easy to find and review.

use std::fmt;

use aws_lc_rs::{constant_time, digest};
use zeroize::Zeroizing;

/// What `Debug` prints in place of a secret.
pub const REDACTED: &str = "[redacted]";

/// A credential: a secret value, a token, or key material.
#[derive(Clone)]
pub struct Secret(Zeroizing<Vec<u8>>);

impl Secret {
    /// Takes ownership of `bytes`; they are wiped when the secret is dropped.
    #[must_use]
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(Zeroizing::new(bytes))
    }

    /// The secret itself. Call this only where the value is being used: written to an
    /// upstream request, hashed, or compared.
    #[must_use]
    pub fn expose(&self) -> &[u8] {
        &self.0
    }

    /// Whether there is nothing here.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// SHA-256 of the value.
    #[must_use]
    pub fn sha256(&self) -> [u8; 32] {
        let mut out = [0u8; 32];
        out.copy_from_slice(digest::digest(&digest::SHA256, &self.0).as_ref());
        out
    }
}

impl<'de> serde::Deserialize<'de> for Secret {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        String::deserialize(deserializer).map(|s| Self::new(s.into_bytes()))
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(REDACTED)
    }
}

/// The stored form of a token: its SHA-256. Tokens are long and random, so a plain
/// hash is enough; there is nothing for a slow hash to protect.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct TokenHash([u8; 32]);

impl TokenHash {
    /// A hash no token has, for comparisons whose result is thrown away.
    pub const ZERO: Self = Self([0; 32]);

    /// Parses 64 hex digits.
    ///
    /// # Errors
    ///
    /// Returns a message when the text is not 64 hex digits.
    pub fn from_hex(s: &str) -> Result<Self, String> {
        let s = s.trim();
        if s.len() != 64 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err("a token hash is 64 hex digits (SHA-256)".into());
        }
        let mut out = [0u8; 32];
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
                .map_err(|_| "a token hash is 64 hex digits (SHA-256)".to_string())?;
        }
        Ok(Self(out))
    }

    /// The hash of `token`.
    #[must_use]
    pub fn of(token: &Secret) -> Self {
        Self(token.sha256())
    }

    /// Hex form, as stored in configuration.
    #[must_use]
    pub fn to_hex(&self) -> String {
        use std::fmt::Write;
        self.0.iter().fold(String::with_capacity(64), |mut s, b| {
            let _ = write!(s, "{b:02x}");
            s
        })
    }

    /// Whether `token` hashes to this value, in constant time.
    #[must_use]
    pub fn matches(&self, token: &Secret) -> bool {
        constant_time::verify_slices_are_equal(&self.0, &token.sha256()).is_ok()
    }
}

impl fmt::Debug for TokenHash {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("TokenHash(..)")
    }
}

/// A new random token: 256 bits, as URL-safe text with a recognisable prefix.
///
/// # Errors
///
/// Fails if the system random source does.
pub fn generate_token() -> anyhow::Result<Secret> {
    use base64::Engine;
    let mut bytes = Zeroizing::new([0u8; 32]);
    aws_lc_rs::rand::fill(bytes.as_mut())
        .map_err(|_| anyhow::anyhow!("the system random source failed"))?;
    let text = format!(
        "skeep_{}",
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes.as_ref())
    );
    Ok(Secret::new(text.into_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn debug_never_shows_the_value() {
        let s = Secret::new(b"hunter2".to_vec());
        assert_eq!(format!("{s:?}"), REDACTED);
        assert_eq!(format!("{:?}", Some(&s)), format!("Some({REDACTED})"));
    }

    #[test]
    fn token_hash_round_trips_and_matches() {
        let token = generate_token().unwrap();
        let hash = TokenHash::of(&token);
        let parsed = TokenHash::from_hex(&hash.to_hex()).unwrap();
        assert!(parsed.matches(&token));
        assert!(!parsed.matches(&Secret::new(b"skeep_wrong".to_vec())));
    }

    #[test]
    fn token_hash_rejects_bad_hex() {
        assert!(TokenHash::from_hex("abc").is_err());
        assert!(TokenHash::from_hex(&"z".repeat(64)).is_err());
        assert!(TokenHash::from_hex(&"é".repeat(32)).is_err());
        assert!(TokenHash::from_hex(&"+f".repeat(32)).is_err());
    }

    #[test]
    fn tokens_are_distinct_and_long() {
        let a = generate_token().unwrap();
        let b = generate_token().unwrap();
        assert_ne!(a.expose(), b.expose());
        assert_eq!(a.expose().len(), "skeep_".len() + 43);
    }
}
