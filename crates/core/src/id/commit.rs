//! Secret-key commitment primitives (`HmacHash`, `BlockCipher`, and `Commit`).

use super::Scheme;
use crate::config::ObjectCfg;
use crate::types::KeyType;
use sha2::{Digest, Sha256};

/// The hash of an HMAC commitment. A key type that is bound to a hash (`CKK_SHA384_HMAC`, ...)
/// computes its commitment with that hash. A generic secret uses SHA-256.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HmacHash {
    /// SHA-1 (`CKK_SHA_1_HMAC`).
    Sha1,
    /// SHA-224 (`CKK_SHA224_HMAC`).
    Sha224,
    /// SHA-256: `CKK_SHA256_HMAC` and generic secrets.
    Sha256,
    /// SHA-384 (`CKK_SHA384_HMAC`).
    Sha384,
    /// SHA-512 (`CKK_SHA512_HMAC`).
    Sha512,
}

impl HmacHash {
    /// Returns the HMAC hash for a secret key type, or `None` if the type cannot compute an HMAC.
    #[must_use]
    pub fn for_key_type(key_type: KeyType) -> Option<HmacHash> {
        match key_type {
            KeyType::GenericSecret | KeyType::Sha256Hmac => Some(HmacHash::Sha256),
            KeyType::Sha1Hmac => Some(HmacHash::Sha1),
            KeyType::Sha224Hmac => Some(HmacHash::Sha224),
            KeyType::Sha384Hmac => Some(HmacHash::Sha384),
            KeyType::Sha512Hmac => Some(HmacHash::Sha512),
            _ => None,
        }
    }
}

/// The block cipher of a key check value (`Commit::KcvEcb`, `Commit::KcvEcbDecrypt`). The key type
/// determines the cipher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BlockCipher {
    /// AES (`CKK_AES`, `CKM_AES_ECB`), with 16-byte blocks.
    Aes,
    /// Three-key Triple DES (`CKK_DES3`, `CKM_DES3_ECB`), with 8-byte blocks.
    Des3,
}

impl BlockCipher {
    /// Returns the block cipher of a secret key type, or `None` if the type is not a block
    /// cipher.
    #[cfg(test)]
    #[must_use]
    pub(crate) fn for_key_type(key_type: KeyType) -> Option<BlockCipher> {
        match key_type {
            KeyType::Aes => Some(BlockCipher::Aes),
            KeyType::Des3 => Some(BlockCipher::Des3),
            _ => None,
        }
    }

    /// Returns the key type of this cipher.
    #[must_use]
    pub fn key_type(self) -> KeyType {
        match self {
            BlockCipher::Aes => KeyType::Aes,
            BlockCipher::Des3 => KeyType::Des3,
        }
    }

    /// Returns the block length in bytes, which is the length of the input that a key check value
    /// encrypts.
    #[must_use]
    pub(crate) fn block_len(self) -> usize {
        match self {
            BlockCipher::Aes => 16,
            BlockCipher::Des3 => 8,
        }
    }
}

/// The commitments of a secret key: a deterministic operation on the token over a public input
/// with domain separation. Each commitment needs a different key usage attribute and gives a
/// different value, so each one is a separate scheme. The lock stores only the SHA-256 of the
/// output (`sri`), and never a MAC or a ciphertext that someone could replay as an output of the
/// key.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Commit {
    /// An HMAC over the label (`CKA_SIGN`; for generic secrets and HMAC key types), with the hash
    /// that the key type determines. All the hashes share one scheme, because the key type is in
    /// the label, so two key types never share an ID.
    Hmac(HmacHash),
    /// A `CKM_AES_CMAC` over the label (`CKA_SIGN`).
    Cmac,
    /// The ECB encryption (`CKM_AES_ECB`, `CKM_DES3_ECB`) of one block, which consists of the first
    /// block-length bytes of SHA-256(label). This is a key check value (`CKA_ENCRYPT`). Only
    /// single-block ECB is used, because CTR or GCM with a fixed nonce would leak information
    /// about the key. Both ciphers share one scheme, as the HMAC hashes do, because the key type
    /// is in the label. This is not the payment industry's KCV (the key's encryption of a zero
    /// block). That block contains no label and no key type, and HSMs give it out freely. The
    /// lock's hash of a whole block also could not be compared with the three bytes that are
    /// printed for a KCV.
    KcvEcb(BlockCipher),
    /// The ECB decryption of one such block (`CKA_DECRYPT`), for keys that can only decrypt.
    KcvEcbDecrypt(BlockCipher),
    /// The `CKM_AES_KEY_WRAP` (RFC 3394, deterministic) of a fixed key, SHA-256(label)
    /// (`CKA_WRAP`).
    Kw,
    /// An HMAC-SHA-256 over the label under a session key that the token derives from the key with
    /// `CKM_HKDF_DERIVE` (SHA-256, extract and expand, the label as both the salt and the info),
    /// and that it never lets out (`CKA_DERIVE`; generic secrets that neither sign nor are
    /// extractable, docs/DESIGN.md §3.1).
    KdfHkdf,
}

impl Commit {
    /// Returns the scheme under which this commitment's ID is recorded.
    #[must_use]
    pub fn scheme(self) -> Scheme {
        match self {
            Commit::Hmac(_) => Scheme::Commitment,
            Commit::Cmac => Scheme::Cmac,
            Commit::KcvEcb(_) => Scheme::KcvEcb,
            Commit::KcvEcbDecrypt(_) => Scheme::KcvEcbDec,
            Commit::Kw => Scheme::Kw,
            Commit::KdfHkdf => Scheme::KdfHkdf,
        }
    }

    /// Returns the usage attribute that a spec must declare to have this commitment computed
    /// (docs/DESIGN.md §3.1).
    #[must_use]
    pub fn usage(self) -> &'static str {
        match self {
            Commit::Hmac(_) | Commit::Cmac => "CKA_SIGN",
            Commit::KcvEcb(_) => "CKA_ENCRYPT",
            Commit::KcvEcbDecrypt(_) => "CKA_DECRYPT",
            Commit::Kw => "CKA_WRAP",
            Commit::KdfHkdf => "CKA_DERIVE",
        }
    }

    /// Returns the kind by which a profile's `commit.<kind>.<key type>.<bytes>` rows name this
    /// commitment (`cakeys_names::CommitKind`, whose table gives the kind's name and the
    /// mechanism that it runs). The kind is the scheme's own name, with the HMAC's hash added for
    /// an HMAC. The hash is added because one scheme covers every hash, and a generic secret does
    /// not determine the hash. The cipher of a check value is not in the kind, because it is the
    /// row's key type, as it is in the label.
    #[must_use]
    pub(crate) fn kind(self) -> cakeys_names::CommitKind {
        use cakeys_names::CommitKind as K;
        match self {
            Commit::Hmac(HmacHash::Sha1) => K::HmacSha1,
            Commit::Hmac(HmacHash::Sha224) => K::HmacSha224,
            Commit::Hmac(HmacHash::Sha256) => K::HmacSha256,
            Commit::Hmac(HmacHash::Sha384) => K::HmacSha384,
            Commit::Hmac(HmacHash::Sha512) => K::HmacSha512,
            Commit::Cmac => K::Cmac,
            Commit::KcvEcb(_) => K::KcvEcb,
            Commit::KcvEcbDecrypt(_) => K::KcvEcbDec,
            Commit::Kw => K::Kw,
            Commit::KdfHkdf => K::KdfHkdf,
        }
    }

    /// Returns the `CKM_` name of the mechanism that the commitment runs. A declared
    /// `CKA_ALLOWED_MECHANISMS` must include it, cakeys-pkcs11's `commit_mechanism` asks the token
    /// for it, and a `commit.*` row was measured with it. It is the mechanism of
    /// `Commit::kind`, with a check value's cipher.
    #[must_use]
    pub fn mechanism(self) -> &'static str {
        let key_type = match self {
            Commit::KcvEcb(c) | Commit::KcvEcbDecrypt(c) => c.key_type().name(),
            // These commitments have no cipher, so the kind alone names the mechanism.
            Commit::Hmac(_) | Commit::Cmac | Commit::Kw | Commit::KdfHkdf => "",
        };
        self.kind().mechanism(key_type)
    }

    /// Returns the name of `Commit::kind`, which is the name that a `commit.*` row uses. There is
    /// one table of names, and the profiles have no names of their own.
    #[must_use]
    pub fn profile_kind(self) -> &'static str {
        self.kind().name()
    }

    /// Returns the label for domain separation, `<commitment label>/<scheme>/<keyType>/<bits>`.
    /// The label includes the intrinsic type, so that the same bytes held as two key types never
    /// share an ID.
    pub fn label(self, commitment_label: &str, object: &ObjectCfg) -> Vec<u8> {
        format!(
            "{commitment_label}/{}/{}/{}",
            self.scheme(),
            object.key_type.map_or("", KeyType::name),
            object.value_len.unwrap_or(0) * 8
        )
        .into_bytes()
    }

    /// Returns the fixed input on which the token operates: the label, or the SHA-256 of the label
    /// (truncated to one block of the cipher for a key check value).
    #[must_use]
    pub fn input(self, commitment_label: &str, object: &ObjectCfg) -> Vec<u8> {
        let label = self.label(commitment_label, object);
        match self {
            Commit::Hmac(_) | Commit::Cmac | Commit::KdfHkdf => label,
            Commit::KcvEcb(c) | Commit::KcvEcbDecrypt(c) => Sha256::digest(&label)[..c.block_len()].to_vec(),
            Commit::Kw => Sha256::digest(&label).to_vec(),
        }
    }
}
