use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn c_string(buf: &[u8]) -> String {
    let end = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
    String::from_utf8_lossy(&buf[..end]).into_owned()
}

pub fn parse_cmdline(bytes: &[u8]) -> Vec<String> {
    bytes
        .split(|&b| b == 0)
        .filter(|part| !part.is_empty())
        .map(|part| String::from_utf8_lossy(part).into_owned())
        .collect()
}

pub fn parse_stat_ppid_starttime(stat: &str) -> Option<(u32, u64)> {
    let close = stat.rfind(')')?;
    let rest = stat.get(close + 1..)?.trim_start();
    let mut fields = rest.split_whitespace();
    let ppid = fields.nth(1)?.parse().ok()?;
    let starttime = fields.nth(17)?.parse().ok()?;
    Some((ppid, starttime))
}

pub fn parse_sockaddr(bytes: &[u8]) -> Option<(IpAddr, u16)> {
    if bytes.len() < 2 {
        return None;
    }
    let family = u16::from_ne_bytes([bytes[0], bytes[1]]);
    match family {
        2 => {
            if bytes.len() < 8 {
                return None;
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let ip = Ipv4Addr::new(bytes[4], bytes[5], bytes[6], bytes[7]);
            Some((IpAddr::V4(ip), port))
        }
        10 => {
            if bytes.len() < 24 {
                return None;
            }
            let port = u16::from_be_bytes([bytes[2], bytes[3]]);
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&bytes[8..24]);
            Some((IpAddr::V6(Ipv6Addr::from(octets)), port))
        }
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn c_string_stops_at_nul() {
        let mut buf = [0u8; 8];
        buf[..3].copy_from_slice(b"etc");
        assert_eq!(c_string(&buf), "etc");
    }

    #[test]
    fn cmdline_splits_on_nul_and_drops_trailing() {
        let bytes = b"/usr/bin/curl\0https://example.com\0";
        assert_eq!(
            parse_cmdline(bytes),
            vec!["/usr/bin/curl".to_string(), "https://example.com".to_string()],
        );
    }

    #[test]
    fn cmdline_empty_is_empty_vec() {
        assert!(parse_cmdline(b"").is_empty());
    }

    #[test]
    fn stat_handles_comm_with_spaces_and_parens() {
        let stat = "4321 (weird )( name) S 4000 4321 4321 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 987654 0 0";
        let (ppid, starttime) = parse_stat_ppid_starttime(stat).expect("parse");
        assert_eq!(ppid, 4000);
        assert_eq!(starttime, 987654);
    }

    #[test]
    fn sockaddr_ipv4_parses_ip_and_port() {
        let mut bytes = vec![0u8; 16];
        bytes[0..2].copy_from_slice(&2u16.to_ne_bytes());
        bytes[2..4].copy_from_slice(&443u16.to_be_bytes());
        bytes[4..8].copy_from_slice(&[93, 184, 216, 34]);
        let (ip, port) = parse_sockaddr(&bytes).expect("parse");
        assert_eq!(ip, IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)));
        assert_eq!(port, 443);
    }

    #[test]
    fn sockaddr_rejects_unknown_family() {
        let bytes = vec![99u8, 0, 0, 0, 0, 0, 0, 0];
        assert!(parse_sockaddr(&bytes).is_none());
    }
}
