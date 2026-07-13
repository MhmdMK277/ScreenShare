use thiserror::Error;

#[derive(Debug, Error)]
pub enum CoreError {
    #[error("malformed packet: {0}")]
    MalformedPacket(&'static str),

    #[error("unsupported protocol version {0}")]
    UnsupportedVersion(u16),

    #[error("unknown codec id {0}")]
    UnknownCodec(u8),

    #[error("crypto failure: {0}")]
    Crypto(&'static str),

    #[error("authentication failed")]
    AuthFailed,

    #[error("serialization: {0}")]
    Serialization(#[from] bincode::Error),
}
