//! Session crypto.
//!
//! Handshake: both sides generate ephemeral x25519 keypairs and exchange
//! public keys in `ClientHello`/`HostHello`. The x25519 shared secret is fed
//! through HKDF-SHA256 (bound to both public keys) to derive two directional
//! ChaCha20-Poly1305 keys — one for client→host, one for host→client — so
//! nonces can never collide across directions.
//!
//! Authentication: the shared secret alone doesn't authenticate anyone
//! (anyone can do DH). The client proves knowledge of the host password with
//! an HMAC-SHA256 over the handshake transcript, keyed by
//! HKDF(password, salt = both public keys). A wrong password produces a
//! wrong proof; the host rejects before any session traffic flows.
//!
//! Stream packets are sealed with the directional key and a nonce built from
//! the packet header (channel, frame_seq, chunk_index) — unique per packet
//! within a session because (frame_seq, chunk_index) never repeats for a
//! direction. Control messages use the same keys with a plain counter nonce.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce};
use hkdf::Hkdf;
use hmac::{Hmac, Mac};
use rand::rngs::OsRng;
use sha2::Sha256;
use x25519_dalek::{EphemeralSecret, PublicKey};

use crate::error::CoreError;

pub struct Keypair {
    secret: EphemeralSecret,
    pub public: [u8; 32],
}

impl Keypair {
    pub fn generate() -> Self {
        let secret = EphemeralSecret::random_from_rng(OsRng);
        let public = *PublicKey::from(&secret).as_bytes();
        Keypair { secret, public }
    }

    /// Consume the keypair and the peer's public key, producing directional
    /// session keys. `is_client` decides which derived key is "ours to send".
    pub fn into_session(self, peer_public: &[u8; 32], is_client: bool) -> SessionKeys {
        let shared = self.secret.diffie_hellman(&PublicKey::from(*peer_public));
        let (client_pub, host_pub) = if is_client {
            (self.public, *peer_public)
        } else {
            (*peer_public, self.public)
        };

        let mut salt = [0u8; 64];
        salt[..32].copy_from_slice(&client_pub);
        salt[32..].copy_from_slice(&host_pub);

        let hk = Hkdf::<Sha256>::new(Some(&salt), shared.as_bytes());
        let mut c2h = [0u8; 32];
        let mut h2c = [0u8; 32];
        hk.expand(b"screenshare v1 c2h", &mut c2h).expect("hkdf");
        hk.expand(b"screenshare v1 h2c", &mut h2c).expect("hkdf");

        let (send_key, recv_key) = if is_client { (c2h, h2c) } else { (h2c, c2h) };
        SessionKeys {
            send: ChaCha20Poly1305::new(Key::from_slice(&send_key)),
            recv: ChaCha20Poly1305::new(Key::from_slice(&recv_key)),
            client_pub,
            host_pub,
        }
    }
}

pub struct SessionKeys {
    send: ChaCha20Poly1305,
    recv: ChaCha20Poly1305,
    client_pub: [u8; 32],
    host_pub: [u8; 32],
}

impl SessionKeys {
    /// Seal a payload with an explicit nonce (see [`stream_nonce`] /
    /// [`counter_nonce`]). Output is ciphertext + 16-byte tag.
    pub fn seal(&self, nonce: &[u8; 12], plaintext: &[u8], aad: &[u8]) -> Vec<u8> {
        self.send
            .encrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: plaintext,
                    aad,
                },
            )
            .expect("chacha20poly1305 encrypt cannot fail")
    }

    pub fn open(&self, nonce: &[u8; 12], ciphertext: &[u8], aad: &[u8]) -> Result<Vec<u8>, CoreError> {
        self.recv
            .decrypt(
                Nonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad,
                },
            )
            .map_err(|_| CoreError::Crypto("decrypt/authenticate failed"))
    }

    /// Compute the password proof for this session's transcript.
    pub fn password_proof(&self, password: &str) -> [u8; 32] {
        password_proof(password, &self.client_pub, &self.host_pub)
    }

    /// Constant-time-ish verification of a received proof.
    pub fn verify_password_proof(&self, password: &str, proof: &[u8; 32]) -> bool {
        let expected = self.password_proof(password);
        // subtle comparison via hmac's ct_eq would be ideal; XOR-fold is
        // sufficient here because the proof is a fixed-size MAC.
        expected
            .iter()
            .zip(proof.iter())
            .fold(0u8, |acc, (a, b)| acc | (a ^ b))
            == 0
    }
}

/// HMAC-SHA256 proof binding the password to this exact handshake.
pub fn password_proof(password: &str, client_pub: &[u8; 32], host_pub: &[u8; 32]) -> [u8; 32] {
    let mut salt = [0u8; 64];
    salt[..32].copy_from_slice(client_pub);
    salt[32..].copy_from_slice(host_pub);

    let hk = Hkdf::<Sha256>::new(Some(&salt), password.as_bytes());
    let mut mac_key = [0u8; 32];
    hk.expand(b"screenshare v1 auth", &mut mac_key).expect("hkdf");

    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(&mac_key).expect("hmac key");
    mac.update(b"screenshare auth proof");
    mac.update(client_pub);
    mac.update(host_pub);
    let out = mac.finalize().into_bytes();
    let mut proof = [0u8; 32];
    proof.copy_from_slice(&out);
    proof
}

/// Nonce for a stream (UDP) packet: channel and packet coordinates.
/// Unique per direction because (frame_seq, chunk_index) never repeats.
pub fn stream_nonce(channel: u8, frame_seq: u32, chunk_index: u16) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = b'S'; // domain-separate from control nonces
    n[1] = channel;
    n[2..6].copy_from_slice(&frame_seq.to_le_bytes());
    n[6..8].copy_from_slice(&chunk_index.to_le_bytes());
    n
}

/// Nonce for the Nth encrypted control message in one direction.
pub fn counter_nonce(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[0] = b'C';
    n[4..12].copy_from_slice(&counter.to_le_bytes());
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    fn handshake() -> (SessionKeys, SessionKeys) {
        let client = Keypair::generate();
        let host = Keypair::generate();
        let client_pub = client.public;
        let host_pub = host.public;
        let client_keys = client.into_session(&host_pub, true);
        let host_keys = host.into_session(&client_pub, false);
        (client_keys, host_keys)
    }

    #[test]
    fn seal_open_roundtrip_both_directions() {
        let (client, host) = handshake();
        let nonce = counter_nonce(0);

        let ct = client.seal(&nonce, b"hello host", b"aad");
        assert_eq!(host.open(&nonce, &ct, b"aad").unwrap(), b"hello host");

        let ct = host.seal(&nonce, b"hello client", b"");
        assert_eq!(client.open(&nonce, &ct, b"").unwrap(), b"hello client");
    }

    #[test]
    fn tampered_ciphertext_rejected() {
        let (client, host) = handshake();
        let nonce = counter_nonce(1);
        let mut ct = client.seal(&nonce, b"payload", b"");
        ct[0] ^= 0xFF;
        assert!(host.open(&nonce, &ct, b"").is_err());
    }

    #[test]
    fn wrong_aad_rejected() {
        let (client, host) = handshake();
        let nonce = counter_nonce(2);
        let ct = client.seal(&nonce, b"payload", b"header-a");
        assert!(host.open(&nonce, &ct, b"header-b").is_err());
    }

    #[test]
    fn password_proof_matches_only_with_same_password() {
        let (client, host) = handshake();
        let proof = client.password_proof("hunter2");
        assert!(host.verify_password_proof("hunter2", &proof));
        assert!(!host.verify_password_proof("hunter3", &proof));
    }

    #[test]
    fn directional_keys_differ() {
        let (client, host) = handshake();
        let nonce = counter_nonce(3);
        let ct = client.seal(&nonce, b"x", b"");
        // Client's own recv key must NOT open client-sent traffic.
        assert!(client.open(&nonce, &ct, b"").is_err());
        assert!(host.open(&nonce, &ct, b"").is_ok());
    }

    #[test]
    fn stream_nonces_unique() {
        let a = stream_nonce(0, 1, 0);
        let b = stream_nonce(0, 1, 1);
        let c = stream_nonce(0, 2, 0);
        let d = stream_nonce(1, 1, 0);
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_ne!(a, d);
    }
}
