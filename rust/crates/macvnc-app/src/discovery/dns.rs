//! Minimal multicast DNS (RFC 6762/6763) wire format for finding Macs.
//!
//! Only what discovery needs: building a query and reading PTR, SRV, TXT and A
//! answers. Every length, count and compression pointer is bounded, and a
//! malformed packet is rejected as a whole.

use std::net::Ipv4Addr;

pub const TYPE_A: u16 = 1;
pub const TYPE_PTR: u16 = 12;
pub const TYPE_TXT: u16 = 16;
pub const TYPE_SRV: u16 = 33;
const CLASS_IN: u16 = 1;
/// The mDNS "unicast response" (QU) bit on a question class.
const CLASS_QU: u16 = 0x8000;

/// Largest DNS name (RFC 1035 §2.3.4).
const MAX_NAME: usize = 255;
const MAX_LABEL: usize = 63;
/// Records read from one packet, across all sections.
const MAX_RECORDS: usize = 256;
/// Compression pointers followed while reading one name.
const MAX_JUMPS: usize = 16;
/// TXT strings kept from one record.
const MAX_TXT_STRINGS: usize = 32;

/// A DNS name as its labels, e.g. `["_rfb", "_tcp", "local"]`.
pub type Name = Vec<String>;

/// Case-insensitive comparison key for a name. Labels are joined with a byte
/// that cannot appear in a label read by [`read_name`].
pub fn key(name: &[String]) -> String {
    name.iter()
        .map(|label| label.to_ascii_lowercase())
        .collect::<Vec<_>>()
        .join("\u{0}")
}

pub fn name(labels: &[&str]) -> Name {
    labels.iter().map(|label| (*label).to_owned()).collect()
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Data {
    Ptr(Name),
    Srv { port: u16, target: Name },
    Txt(Vec<Vec<u8>>),
    A(Ipv4Addr),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Record {
    pub name: Name,
    pub ttl: u32,
    pub data: Data,
}

/// Builds a one-shot query. Sent from an ephemeral port, it is a "legacy
/// unicast" query: responders answer the sender directly (RFC 6762 §6.7).
pub fn query(questions: &[(Name, u16)]) -> Vec<u8> {
    let mut out = Vec::with_capacity(512);
    out.extend_from_slice(&[0, 0, 0, 0]); // ID 0, standard query
    out.extend_from_slice(&(questions.len() as u16).to_be_bytes());
    out.extend_from_slice(&[0; 6]);
    for (name, kind) in questions {
        for label in name {
            let bytes = label.as_bytes();
            let len = bytes.len().min(MAX_LABEL);
            out.push(len as u8);
            out.extend_from_slice(&bytes[..len]);
        }
        out.push(0);
        out.extend_from_slice(&kind.to_be_bytes());
        out.extend_from_slice(&(CLASS_IN | CLASS_QU).to_be_bytes());
    }
    out
}

/// Parses a response. Returns `None` for queries and malformed packets.
pub fn parse(packet: &[u8]) -> Option<Vec<Record>> {
    let header = packet.get(..12)?;
    let flags = u16::from_be_bytes([header[2], header[3]]);
    if flags & 0x8000 == 0 || flags & 0x000f != 0 {
        return None; // not a response, or an error response
    }
    let count = |i: usize| u16::from_be_bytes([header[i], header[i + 1]]) as usize;
    let questions = count(4);
    let records = count(6) + count(8) + count(10);
    if questions > MAX_RECORDS || records > MAX_RECORDS {
        return None;
    }
    let mut at = 12;
    for _ in 0..questions {
        read_name(packet, &mut at)?;
        at = at.checked_add(4).filter(|&end| end <= packet.len())?;
    }
    let mut out = Vec::new();
    for _ in 0..records {
        let name = read_name(packet, &mut at)?;
        let fixed = packet.get(at..at.checked_add(10)?)?;
        let kind = u16::from_be_bytes([fixed[0], fixed[1]]);
        let ttl = u32::from_be_bytes([fixed[4], fixed[5], fixed[6], fixed[7]]);
        let len = u16::from_be_bytes([fixed[8], fixed[9]]) as usize;
        let start = at + 10;
        let end = start.checked_add(len).filter(|&end| end <= packet.len())?;
        let rdata = &packet[start..end];
        let data = match kind {
            TYPE_A if len == 4 => Some(Data::A(Ipv4Addr::new(
                rdata[0], rdata[1], rdata[2], rdata[3],
            ))),
            TYPE_A => return None,
            TYPE_PTR => {
                let mut cursor = start;
                let target = read_name(packet, &mut cursor)?;
                if cursor != end {
                    return None;
                }
                Some(Data::Ptr(target))
            }
            TYPE_SRV => {
                // priority(2) weight(2) port(2) target
                let port = u16::from_be_bytes([*rdata.get(4)?, *rdata.get(5)?]);
                let mut cursor = start + 6;
                let target = read_name(packet, &mut cursor)?;
                if cursor != end {
                    return None;
                }
                Some(Data::Srv { port, target })
            }
            TYPE_TXT => Some(Data::Txt(read_txt(rdata)?)),
            _ => None,
        };
        if let Some(data) = data {
            out.push(Record { name, ttl, data });
        }
        at = end;
    }
    Some(out)
}

fn read_txt(mut rdata: &[u8]) -> Option<Vec<Vec<u8>>> {
    let mut out = Vec::new();
    while let Some((&len, rest)) = rdata.split_first() {
        let value = rest.get(..len as usize)?;
        if out.len() < MAX_TXT_STRINGS {
            out.push(value.to_vec());
        }
        rdata = &rest[len as usize..];
    }
    Some(out)
}

/// Reads a possibly compressed name starting at `*at`, advancing `*at` past
/// its in-place bytes. Pointers must point strictly backwards, so a packet
/// cannot make the reader loop.
fn read_name(packet: &[u8], at: &mut usize) -> Option<Name> {
    let mut labels = Vec::new();
    let mut total = 0usize;
    let mut cursor = *at;
    let mut jumps = 0;
    let mut resume = None;
    loop {
        let len = *packet.get(cursor)? as usize;
        match len & 0xc0 {
            0x00 if len == 0 => {
                cursor += 1;
                break;
            }
            0x00 => {
                let label = packet.get(cursor + 1..cursor + 1 + len)?;
                total += len + 1;
                if total > MAX_NAME || label.contains(&0) {
                    return None;
                }
                labels.push(String::from_utf8_lossy(label).into_owned());
                cursor += 1 + len;
            }
            0xc0 => {
                let low = *packet.get(cursor + 1)? as usize;
                let target = ((len & 0x3f) << 8) | low;
                jumps += 1;
                if target >= cursor || jumps > MAX_JUMPS {
                    return None;
                }
                resume.get_or_insert(cursor + 2);
                cursor = target;
            }
            _ => return None, // reserved label types
        }
    }
    *at = resume.unwrap_or(cursor);
    Some(labels)
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// Test-only response writer; names are written uncompressed unless the
    /// test inserts pointers by hand.
    #[derive(Default)]
    pub struct Writer {
        answers: Vec<u8>,
        count: u16,
    }

    pub fn encode_name(out: &mut Vec<u8>, name: &[&str]) {
        for label in name {
            out.push(label.len() as u8);
            out.extend_from_slice(label.as_bytes());
        }
        out.push(0);
    }

    impl Writer {
        pub fn record(mut self, name: &[&str], kind: u16, ttl: u32, rdata: &[u8]) -> Self {
            encode_name(&mut self.answers, name);
            self.answers.extend_from_slice(&kind.to_be_bytes());
            self.answers.extend_from_slice(&0x8001u16.to_be_bytes());
            self.answers.extend_from_slice(&ttl.to_be_bytes());
            self.answers
                .extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            self.answers.extend_from_slice(rdata);
            self.count += 1;
            self
        }
        pub fn ptr(self, name: &[&str], target: &[&str]) -> Self {
            let mut rdata = Vec::new();
            encode_name(&mut rdata, target);
            self.record(name, TYPE_PTR, 4500, &rdata)
        }
        pub fn srv(self, name: &[&str], port: u16, target: &[&str]) -> Self {
            let mut rdata = vec![0, 0, 0, 0];
            rdata.extend_from_slice(&port.to_be_bytes());
            encode_name(&mut rdata, target);
            self.record(name, TYPE_SRV, 120, &rdata)
        }
        pub fn txt(self, name: &[&str], strings: &[&str]) -> Self {
            let mut rdata = Vec::new();
            for s in strings {
                rdata.push(s.len() as u8);
                rdata.extend_from_slice(s.as_bytes());
            }
            self.record(name, TYPE_TXT, 4500, &rdata)
        }
        pub fn a(self, name: &[&str], ip: [u8; 4]) -> Self {
            self.record(name, TYPE_A, 120, &ip)
        }
        pub fn finish(self) -> Vec<u8> {
            let mut out = vec![0, 0, 0x84, 0, 0, 0];
            out.extend_from_slice(&self.count.to_be_bytes());
            out.extend_from_slice(&[0, 0, 0, 0]);
            out.extend_from_slice(&self.answers);
            out
        }
    }

    #[test]
    fn query_asks_for_unicast_ptr() {
        let packet = query(&[(name(&["_rfb", "_tcp", "local"]), TYPE_PTR)]);
        assert_eq!(&packet[..12], &[0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0]);
        assert_eq!(&packet[12..17], b"\x04_rfb");
        assert_eq!(&packet[packet.len() - 4..], &[0, 12, 0x80, 1]);
    }

    #[test]
    fn parses_all_record_types() {
        let packet = Writer::default()
            .ptr(
                &["_rfb", "_tcp", "local"],
                &["Studio Mac", "_rfb", "_tcp", "local"],
            )
            .srv(
                &["Studio Mac", "_rfb", "_tcp", "local"],
                5900,
                &["studio", "local"],
            )
            .txt(
                &["Studio Mac", "_device-info", "_tcp", "local"],
                &["model=Macmini9,1"],
            )
            .a(&["studio", "local"], [192, 0, 2, 10])
            .finish();
        let records = parse(&packet).unwrap();
        assert_eq!(records.len(), 4);
        assert_eq!(
            records[1].data,
            Data::Srv {
                port: 5900,
                target: name(&["studio", "local"])
            }
        );
        assert_eq!(records[3].data, Data::A(Ipv4Addr::new(192, 0, 2, 10)));
        assert_eq!(
            records[2].data,
            Data::Txt(vec![b"model=Macmini9,1".to_vec()])
        );
    }

    #[test]
    fn follows_backward_compression_pointers() {
        // PTR owner at offset 12, target "Mac" + pointer back to it.
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        encode_name(&mut packet, &["_rfb", "_tcp", "local"]);
        packet.extend_from_slice(&[0, 12, 0, 1, 0, 0, 0, 120, 0, 6]);
        packet.extend_from_slice(&[3, b'M', b'a', b'c', 0xc0, 12]);
        let records = parse(&packet).unwrap();
        assert_eq!(
            records[0].data,
            Data::Ptr(name(&["Mac", "_rfb", "_tcp", "local"]))
        );
    }

    #[test]
    fn rejects_forward_and_self_pointers() {
        let mut packet = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        packet.extend_from_slice(&[0xc0, 12]); // points at itself
        packet.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 1, 2, 3, 4]);
        assert!(parse(&packet).is_none());
        packet[12..14].copy_from_slice(&[0xc0, 20]); // points forwards
        assert!(parse(&packet).is_none());
    }

    #[test]
    fn rejects_truncated_and_oversized_packets() {
        let packet = Writer::default()
            .a(&["studio", "local"], [192, 0, 2, 10])
            .finish();
        for end in 0..packet.len() {
            assert!(parse(&packet[..end]).is_none(), "accepted {end} bytes");
        }
        let mut many = packet.clone();
        many[6..8].copy_from_slice(&1000u16.to_be_bytes());
        assert!(parse(&many).is_none());
        let mut long_name = vec![0, 0, 0x84, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        for _ in 0..5 {
            long_name.push(63);
            long_name.extend_from_slice(&[b'a'; 63]);
        }
        long_name.push(0);
        long_name.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 120, 0, 4, 1, 2, 3, 4]);
        assert!(parse(&long_name).is_none());
    }

    #[test]
    fn ignores_queries_and_unknown_types() {
        let mut query_packet = query(&[(name(&["_rfb", "_tcp", "local"]), TYPE_PTR)]);
        assert!(parse(&query_packet).is_none());
        query_packet[2] = 0x84;
        assert_eq!(parse(&query_packet).unwrap(), vec![]);
        let aaaa = Writer::default()
            .record(&["studio", "local"], 28, 120, &[0; 16])
            .finish();
        assert_eq!(parse(&aaaa).unwrap(), vec![]);
    }
}
