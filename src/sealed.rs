//! Small secrets stored in PostgreSQL, sealed with AES-256-GCM under a key
//! derived from the bridge secret, which the database doesn't hold.

use crate::server::AppState;
use hmac::{Hmac, Mac};
use ring::{
    aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM, NONCE_LEN},
    rand::{SecureRandom, SystemRandom},
};
use sha2::Sha256;

/// The key for one purpose, or None without a bridge secret.
pub fn key(state: &AppState, purpose: &str) -> Option<LessSafeKey> {
    let mut mac =
        Hmac::<Sha256>::new_from_slice(state.account_bridge_secret.as_ref()?.as_slice()).ok()?;
    mac.update(purpose.as_bytes());
    let key = UnboundKey::new(&AES_256_GCM, &mac.finalize().into_bytes()).ok()?;
    Some(LessSafeKey::new(key))
}

/// Nonce, then ciphertext and tag. `context` must be the same to open it.
pub fn seal(key: &LessSafeKey, context: &[u8], secret: &[u8]) -> Option<Vec<u8>> {
    let mut nonce = [0u8; NONCE_LEN];
    SystemRandom::new().fill(&mut nonce).ok()?;
    let mut sealed = secret.to_vec();
    key.seal_in_place_append_tag(
        Nonce::assume_unique_for_key(nonce),
        Aad::from(context),
        &mut sealed,
    )
    .ok()?;
    Some([nonce.as_slice(), &sealed].concat())
}

pub fn unseal(key: &LessSafeKey, context: &[u8], sealed: &[u8]) -> Option<Vec<u8>> {
    let (nonce, body) = sealed.split_at_checked(NONCE_LEN)?;
    let mut body = body.to_vec();
    let nonce = Nonce::try_assume_unique_for_key(nonce).ok()?;
    Some(
        key.open_in_place(nonce, Aad::from(context), &mut body)
            .ok()?
            .to_vec(),
    )
}
