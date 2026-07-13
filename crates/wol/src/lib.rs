//! Wake-on-LAN support: MAC address parsing, magic-packet construction, and
//! UDP broadcast delivery.
//!
//! A Wake-on-LAN "magic packet" is 6 bytes of `0xFF` followed by the target
//! machine's MAC address repeated 16 times (102 bytes total), optionally
//! suffixed with a 6-byte SecureOn password (108 bytes). It is typically sent
//! as a UDP datagram to the broadcast address on port 9 or 7.

use std::fmt;
use std::net::{Ipv4Addr, SocketAddrV4, UdpSocket};
use std::str::FromStr;
use std::time::Duration;

/// Errors produced by this crate.
#[derive(Debug, thiserror::Error)]
pub enum WolError {
    /// The input string is not a recognizable MAC address.
    #[error("invalid MAC address: {0}")]
    InvalidMac(String),
    /// A prefix length greater than 32 was supplied.
    #[error("invalid prefix length {0} (must be 0..=32)")]
    InvalidPrefix(u8),
    /// A socket operation failed.
    #[error("socket error: {0}")]
    Io(#[from] std::io::Error),
}

/// A MAC address.
///
/// Parses `"aa:bb:cc:dd:ee:ff"`, `"AA-BB-CC-DD-EE-FF"`, `"aabb.ccdd.eeff"`
/// (Cisco dotted), and bare `"aabbccddeeff"`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct MacAddr(pub [u8; 6]);

impl MacAddr {
    /// The raw six octets.
    pub fn octets(&self) -> [u8; 6] {
        self.0
    }
}

impl FromStr for MacAddr {
    type Err = WolError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let err = || WolError::InvalidMac(s.to_string());

        // Determine grouping from the separator used.
        let hex: String = if s.contains(':') || s.contains('-') {
            let sep = if s.contains(':') { ':' } else { '-' };
            let groups: Vec<&str> = s.split(sep).collect();
            if groups.len() != 6 || groups.iter().any(|g| g.len() != 2) {
                return Err(err());
            }
            groups.concat()
        } else if s.contains('.') {
            let groups: Vec<&str> = s.split('.').collect();
            if groups.len() != 3 || groups.iter().any(|g| g.len() != 4) {
                return Err(err());
            }
            groups.concat()
        } else {
            s.to_string()
        };

        if hex.len() != 12 || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(err());
        }

        let mut octets = [0u8; 6];
        for (i, octet) in octets.iter_mut().enumerate() {
            *octet = u8::from_str_radix(&hex[i * 2..i * 2 + 2], 16).map_err(|_| err())?;
        }
        Ok(MacAddr(octets))
    }
}

impl fmt::Display for MacAddr {
    /// Canonical lowercase colon-separated form, e.g. `aa:bb:cc:dd:ee:ff`.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let [a, b, c, d, e, g] = self.0;
        write!(f, "{a:02x}:{b:02x}:{c:02x}:{d:02x}:{e:02x}:{g:02x}")
    }
}

/// Builds the 102-byte magic packet: six `0xFF` bytes followed by the MAC
/// address repeated 16 times.
pub fn magic_packet(mac: MacAddr) -> [u8; 102] {
    let mut packet = [0xFFu8; 102];
    for rep in 0..16 {
        packet[6 + rep * 6..6 + (rep + 1) * 6].copy_from_slice(&mac.0);
    }
    packet
}

/// Builds a 108-byte magic packet with a SecureOn password suffix: the
/// standard 102-byte packet followed by the six password bytes.
pub fn magic_packet_secureon(mac: MacAddr, password: [u8; 6]) -> [u8; 108] {
    let mut packet = [0u8; 108];
    packet[..102].copy_from_slice(&magic_packet(mac));
    packet[102..].copy_from_slice(&password);
    packet
}

/// Options controlling where and how the magic packet is sent.
#[derive(Debug, Clone)]
pub struct WakeOptions {
    /// Where to send. Default: `255.255.255.255` (limited broadcast).
    /// For cross-VLAN waking use the subnet-directed broadcast,
    /// e.g. `192.168.1.255` (see [`directed_broadcast`]).
    pub broadcast: Ipv4Addr,
    /// UDP destination port; 9 ("discard") by default, 7 also common.
    pub port: u16,
    /// Number of times to send the packet (default 3). WoL is fire-and-forget
    /// UDP; repetition covers loss.
    pub repeat: u32,
    /// Delay between repeated sends (default 100 ms).
    pub repeat_delay: Duration,
}

impl Default for WakeOptions {
    fn default() -> Self {
        Self {
            broadcast: Ipv4Addr::BROADCAST,
            port: 9,
            repeat: 3,
            repeat_delay: Duration::from_millis(100),
        }
    }
}

/// Sends the magic packet for `mac` according to `options`.
///
/// Binds an ephemeral UDP socket on `0.0.0.0`, enables `SO_BROADCAST`, and
/// sends the packet `options.repeat` times with `options.repeat_delay`
/// between sends.
pub fn wake(mac: MacAddr, options: &WakeOptions) -> Result<(), WolError> {
    let packet = magic_packet(mac);
    let socket = UdpSocket::bind((Ipv4Addr::UNSPECIFIED, 0))?;
    socket.set_broadcast(true)?;
    let dest = SocketAddrV4::new(options.broadcast, options.port);
    for i in 0..options.repeat {
        if i > 0 && !options.repeat_delay.is_zero() {
            std::thread::sleep(options.repeat_delay);
        }
        socket.send_to(&packet, dest)?;
    }
    Ok(())
}

/// Sends the magic packet for `mac` with default [`WakeOptions`].
pub fn wake_simple(mac: MacAddr) -> Result<(), WolError> {
    wake(mac, &WakeOptions::default())
}

/// Computes the subnet-directed broadcast address for `ip`/`prefix_len`,
/// e.g. `(192.168.1.57, 24)` → `192.168.1.255`.
///
/// Prefixes 31 and 32 have no distinct broadcast address (RFC 3021
/// point-to-point / host routes), so the address itself is returned.
/// Prefix lengths greater than 32 are rejected.
pub fn directed_broadcast(ip: Ipv4Addr, prefix_len: u8) -> Result<Ipv4Addr, WolError> {
    if prefix_len > 32 {
        return Err(WolError::InvalidPrefix(prefix_len));
    }
    if prefix_len >= 31 {
        return Ok(ip);
    }
    let host_mask = u32::MAX >> prefix_len;
    Ok(Ipv4Addr::from(u32::from(ip) | host_mask))
}

#[cfg(test)]
mod tests {
    use super::*;

    const MAC: MacAddr = MacAddr([0xAA, 0xBB, 0xCC, 0xDD, 0xEE, 0xFF]);

    // ---- MAC parsing ----

    #[test]
    fn parses_colon_format() {
        assert_eq!("aa:bb:cc:dd:ee:ff".parse::<MacAddr>().unwrap(), MAC);
    }

    #[test]
    fn parses_dash_format() {
        assert_eq!("AA-BB-CC-DD-EE-FF".parse::<MacAddr>().unwrap(), MAC);
    }

    #[test]
    fn parses_cisco_dotted_format() {
        assert_eq!("aabb.ccdd.eeff".parse::<MacAddr>().unwrap(), MAC);
    }

    #[test]
    fn parses_bare_format() {
        assert_eq!("aabbccddeeff".parse::<MacAddr>().unwrap(), MAC);
    }

    #[test]
    fn parses_mixed_case() {
        assert_eq!("Aa:bB:CC:dd:Ee:fF".parse::<MacAddr>().unwrap(), MAC);
        assert_eq!("AaBbCcDdEeFf".parse::<MacAddr>().unwrap(), MAC);
        assert_eq!("AABB.ccdd.EeFf".parse::<MacAddr>().unwrap(), MAC);
    }

    #[test]
    fn rejects_empty() {
        assert!("".parse::<MacAddr>().is_err());
    }

    #[test]
    fn rejects_wrong_length() {
        assert!("aa:bb:cc:dd:ee".parse::<MacAddr>().is_err()); // 5 groups
        assert!("aa:bb:cc:dd:ee:ff:00".parse::<MacAddr>().is_err()); // 7 groups
        assert!("aa:bb:cc:dd:ee:f".parse::<MacAddr>().is_err()); // short group
        assert!("aa:bbb:cc:dd:ee:ff".parse::<MacAddr>().is_err()); // long group
        assert!("aabbccddeef".parse::<MacAddr>().is_err()); // 11 hex chars
        assert!("aabbccddeeff0".parse::<MacAddr>().is_err()); // 13 hex chars
        assert!("aabb.ccdd.eef".parse::<MacAddr>().is_err()); // short dotted group
        assert!("aabb.ccdd".parse::<MacAddr>().is_err()); // 2 dotted groups
        assert!("aabb.ccdd.eeff.0011".parse::<MacAddr>().is_err()); // 4 dotted groups
    }

    #[test]
    fn rejects_bad_hex() {
        assert!("gg:bb:cc:dd:ee:ff".parse::<MacAddr>().is_err());
        assert!("aa:bb:cc:dd:ee:fg".parse::<MacAddr>().is_err());
        assert!("zzbbccddeeff".parse::<MacAddr>().is_err());
        assert!("aabb.ccdd.eefg".parse::<MacAddr>().is_err());
    }

    #[test]
    fn rejects_wrong_separators() {
        assert!("aa:bb-cc:dd:ee:ff".parse::<MacAddr>().is_err()); // mixed
        assert!("aa bb cc dd ee ff".parse::<MacAddr>().is_err()); // spaces
        assert!("aa_bb_cc_dd_ee_ff".parse::<MacAddr>().is_err()); // underscores
        assert!("aa.bb.cc.dd.ee.ff".parse::<MacAddr>().is_err()); // dotted pairs
    }

    #[test]
    fn display_is_canonical_lowercase() {
        assert_eq!(MAC.to_string(), "aa:bb:cc:dd:ee:ff");
        assert_eq!(
            MacAddr([0x01, 0x02, 0x0A, 0x00, 0xF0, 0x0F]).to_string(),
            "01:02:0a:00:f0:0f"
        );
    }

    #[test]
    fn display_roundtrips_through_parse() {
        for s in [
            "aa:bb:cc:dd:ee:ff",
            "00:11:22:33:44:55",
            "f0:0d:be:ef:00:01",
        ] {
            let mac: MacAddr = s.parse().unwrap();
            assert_eq!(mac.to_string(), s);
            assert_eq!(mac.to_string().parse::<MacAddr>().unwrap(), mac);
        }
    }

    // ---- Magic packet layout ----

    #[test]
    fn magic_packet_layout() {
        let packet = magic_packet(MAC);
        assert_eq!(packet.len(), 102);
        assert!(packet[..6].iter().all(|&b| b == 0xFF));
        for rep in 0..16 {
            assert_eq!(
                &packet[6 + rep * 6..6 + (rep + 1) * 6],
                &MAC.0,
                "repetition {rep}"
            );
        }
    }

    #[test]
    fn magic_packet_secureon_layout() {
        let password = [1, 2, 3, 4, 5, 6];
        let packet = magic_packet_secureon(MAC, password);
        assert_eq!(packet.len(), 108);
        assert_eq!(&packet[..102], &magic_packet(MAC));
        assert_eq!(&packet[102..], &password);
    }

    // ---- directed_broadcast ----

    #[test]
    fn directed_broadcast_slash_24() {
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(192, 168, 1, 57), 24).unwrap(),
            Ipv4Addr::new(192, 168, 1, 255)
        );
    }

    #[test]
    fn directed_broadcast_slash_16() {
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(10, 20, 30, 40), 16).unwrap(),
            Ipv4Addr::new(10, 20, 255, 255)
        );
    }

    #[test]
    fn directed_broadcast_slash_20_non_octet_aligned() {
        // 172.16.32.0/20 spans 172.16.32.0 - 172.16.47.255.
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(172, 16, 37, 9), 20).unwrap(),
            Ipv4Addr::new(172, 16, 47, 255)
        );
    }

    #[test]
    fn directed_broadcast_slash_31_and_32_return_ip() {
        let ip = Ipv4Addr::new(192, 168, 1, 57);
        assert_eq!(directed_broadcast(ip, 31).unwrap(), ip);
        assert_eq!(directed_broadcast(ip, 32).unwrap(), ip);
    }

    #[test]
    fn directed_broadcast_slash_0() {
        assert_eq!(
            directed_broadcast(Ipv4Addr::new(1, 2, 3, 4), 0).unwrap(),
            Ipv4Addr::BROADCAST
        );
    }

    #[test]
    fn directed_broadcast_rejects_prefix_over_32() {
        assert!(matches!(
            directed_broadcast(Ipv4Addr::new(1, 2, 3, 4), 33),
            Err(WolError::InvalidPrefix(33))
        ));
    }

    // ---- Wire behavior ----

    #[test]
    fn wake_sends_magic_packet_over_loopback() {
        let receiver = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        receiver
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let port = receiver.local_addr().unwrap().port();

        let options = WakeOptions {
            broadcast: Ipv4Addr::LOCALHOST,
            port,
            repeat: 1,
            repeat_delay: Duration::ZERO,
        };
        wake(MAC, &options).unwrap();

        let mut buf = [0u8; 256];
        let (len, _) = receiver.recv_from(&mut buf).unwrap();
        assert_eq!(len, 102);
        assert_eq!(&buf[..102], &magic_packet(MAC));
    }
}
