use std::fmt;

use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use p256::elliptic_curve::Generate;
use serde::{Deserialize, Serialize};
use thiserror::Error;
use time::OffsetDateTime;
use url::Url;
use uuid::Uuid;

/// Maximum compact JWS proof length accepted by RFC 9449 servers.
pub const DPOP_MAX_PROOF_BYTES: usize = 4096;

/// Structured errors from ephemeral ES256 DPoP proof generation.
#[derive(Debug, Error)]
pub enum DpopError {
    #[error("invalid DPoP target URL `{url}`: {reason}")]
    InvalidUrl { url: String, reason: String },
    #[error("invalid DPoP HTTP method `{0}`")]
    InvalidMethod(String),
    #[error("invalid DPoP jti length (must be 1..=128 characters)")]
    InvalidJti,
    #[error("failed to extract P-256 public key coordinates")]
    InvalidPublicKey,
    #[error("failed to serialize DPoP JWT: {0}")]
    Json(#[from] serde_json::Error),
    #[error("DPoP proof exceeded {DPOP_MAX_PROOF_BYTES} bytes")]
    ProofTooLarge,
}

/// Public EC P-256 JWK embedded in the DPoP protected header (strictly public coordinates only;
/// never carries private key fields such as `d`, `p`, `q`, `dp`, `dq`, `qi`, or `k`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DpopPublicJwk {
    pub kty: String,
    pub crv: String,
    pub x: String,
    pub y: String,
}

#[derive(Serialize)]
struct DpopHeader<'a> {
    typ: &'static str,
    alg: &'static str,
    jwk: &'a DpopPublicJwk,
}

#[derive(Serialize)]
struct DpopPayload<'a> {
    jti: &'a str,
    htm: &'a str,
    htu: &'a str,
    iat: i64,
}

/// Ephemeral in-memory ES256 (P-256) DPoP proof signer for one OAuth Device Code handshake.
///
/// Never persisted to disk or vault; `p256::ecdsa::SigningKey` implements `ZeroizeOnDrop` so key
/// material is zeroized immediately when this value is dropped upon token receipt or failure.
pub struct DpopSigner {
    signing_key: SigningKey,
    public_jwk: DpopPublicJwk,
}

impl fmt::Debug for DpopSigner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DpopSigner")
            .field("signing_key", &"[REDACTED]")
            .field("public_jwk", &self.public_jwk)
            .finish()
    }
}

/// Normalizes an HTTP/HTTPS URL into the RFC 9449 `htu` claim (`<origin><pathname>`, stripping
/// any query string and fragment).
pub fn normalize_htu(raw_url: &str) -> Result<String, DpopError> {
    let parsed = Url::parse(raw_url).map_err(|err| DpopError::InvalidUrl {
        url: raw_url.to_owned(),
        reason: err.to_string(),
    })?;
    if !matches!(parsed.scheme(), "http" | "https") {
        return Err(DpopError::InvalidUrl {
            url: raw_url.to_owned(),
            reason: "DPoP URL scheme must be `http` or `https`".to_owned(),
        });
    }
    let origin = parsed.origin().ascii_serialization();
    if origin == "null" {
        return Err(DpopError::InvalidUrl {
            url: raw_url.to_owned(),
            reason: "URL has an opaque origin".to_owned(),
        });
    }
    Ok(format!("{origin}{}", parsed.path()))
}

impl DpopSigner {
    /// Generates a fresh ephemeral P-256 signing keypair strictly in memory.
    pub fn generate() -> Self {
        let signing_key = SigningKey::generate();
        let point = signing_key.verifying_key().to_sec1_point(false);
        let bytes = point.as_bytes();
        // Uncompressed NIST P-256 SEC1 point is strictly 65 bytes: `0x04 || x(32) || y(32)`.
        let (x_slice, y_slice) = if bytes.len() == 65 && bytes[0] == 0x04 {
            (&bytes[1..33], &bytes[33..65])
        } else {
            (&[][..], &[][..])
        };
        let public_jwk = DpopPublicJwk {
            kty: "EC".to_owned(),
            crv: "P-256".to_owned(),
            x: URL_SAFE_NO_PAD.encode(x_slice),
            y: URL_SAFE_NO_PAD.encode(y_slice),
        };
        Self {
            signing_key,
            public_jwk,
        }
    }

    /// Borrows the public EC P-256 JWK embedded in proofs signed by this ephemeral key.
    pub fn public_jwk(&self) -> &DpopPublicJwk {
        &self.public_jwk
    }

    /// Signs a fresh RFC 9449 ES256 DPoP proof for `(method, url)` with a newly minted UUID v4
    /// `jti` and current UTC Unix timestamp `iat`.
    pub fn proof(&self, method: &str, url: &str) -> Result<String, DpopError> {
        let iat = OffsetDateTime::now_utc().unix_timestamp();
        let jti = Uuid::new_v4().to_string();
        self.proof_with_claims(method, url, iat, &jti)
    }

    /// Signs an RFC 9449 ES256 DPoP proof using explicit `(iat, jti)` claims.
    pub fn proof_with_claims(
        &self,
        method: &str,
        url: &str,
        iat: i64,
        jti: &str,
    ) -> Result<String, DpopError> {
        if self.public_jwk.x.is_empty() || self.public_jwk.y.is_empty() {
            return Err(DpopError::InvalidPublicKey);
        }
        let htm = method.trim().to_ascii_uppercase();
        if htm.is_empty() || !htm.bytes().all(|b| b.is_ascii_uppercase()) {
            return Err(DpopError::InvalidMethod(method.to_owned()));
        }
        if jti.is_empty() || jti.len() > 128 {
            return Err(DpopError::InvalidJti);
        }
        let htu = normalize_htu(url)?;

        let header = DpopHeader {
            typ: "dpop+jwt",
            alg: "ES256",
            jwk: &self.public_jwk,
        };
        let payload = DpopPayload {
            jti,
            htm: &htm,
            htu: &htu,
            iat,
        };

        let header_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header)?);
        let payload_b64 = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&payload)?);
        let signing_input = format!("{header_b64}.{payload_b64}");

        // IEEE P1363 raw `r || s` (64 bytes) required by JWS ES256 (RFC 7515).
        let signature: Signature = self.signing_key.sign(signing_input.as_bytes());
        let sig_b64 = URL_SAFE_NO_PAD.encode(signature.to_bytes());
        let compact = format!("{signing_input}.{sig_b64}");
        if compact.len() > DPOP_MAX_PROOF_BYTES {
            return Err(DpopError::ProofTooLarge);
        }
        Ok(compact)
    }
}
