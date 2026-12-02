//! Finds Macs on the local network that advertise Screen Sharing over Bonjour.
//!
//! macOS announces Screen Sharing as the `_rfb._tcp` service and the hardware
//! model as `_device-info._tcp`. A scan sends short multicast DNS queries from
//! an ephemeral port on each active IPv4 interface and reads the unicast
//! replies, so it needs no listener on UDP 5353 and no Bonjour install.
//!
//! Results are unauthenticated hints: picking one only fills in the address.
//! Nothing here connects or sends credentials.

mod dns;

use dns::{Data, Name, Record};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket},
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};

const MDNS: SocketAddrV4 = SocketAddrV4::new(Ipv4Addr::new(224, 0, 0, 251), 5353);
/// How long one scan listens for replies.
const SCAN_TIME: Duration = Duration::from_millis(3000);
/// Query resend times within a scan; later rounds ask for missing details.
const SEND_AT_MS: [u64; 4] = [0, 300, 1000, 2000];
/// Background rescan interval while the connect form is shown.
const RESCAN_AFTER: Duration = Duration::from_secs(30);
#[cfg(windows)]
const MAX_INTERFACES: usize = 16;
const MAX_ENTRIES: usize = 128;
const MAX_MACS: usize = 64;
const MAX_ADDRESSES: usize = 8;
const MAX_QUESTIONS: usize = 12;
const MAX_PACKET: usize = 9000;

fn rfb_service() -> Name {
    dns::name(&["_rfb", "_tcp", "local"])
}

/// A Mac that answered a scan.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NearbyMac {
    /// The Mac's sharing name, e.g. "Studio Mac mini".
    pub name: String,
    /// Its Bonjour host name, e.g. "studio.local".
    pub host: String,
    pub address: Ipv4Addr,
    pub port: u16,
    /// A readable model family such as "Mac mini", when the Mac reports one.
    pub model: Option<String>,
}

#[derive(Debug, Clone, Default)]
pub struct Snapshot {
    pub macs: Vec<NearbyMac>,
    pub scanning: bool,
    /// At least one scan has finished.
    pub scanned: bool,
    pub error: Option<String>,
}

/// Runs scans on a background thread and keeps the latest result.
pub struct Discovery {
    shared: Arc<Mutex<Snapshot>>,
    repaint: Arc<dyn Fn() + Send + Sync>,
    last_scan: Option<Instant>,
    enabled: bool,
}

impl Discovery {
    pub fn new(repaint: Arc<dyn Fn() + Send + Sync>) -> Self {
        Self {
            shared: Arc::default(),
            repaint,
            last_scan: None,
            enabled: true,
        }
    }

    /// Fixed results for the synthetic UI check; never touches the network.
    pub fn synthetic(macs: Vec<NearbyMac>) -> Self {
        Self {
            shared: Arc::new(Mutex::new(Snapshot {
                macs,
                scanned: true,
                ..Snapshot::default()
            })),
            repaint: Arc::new(|| {}),
            last_scan: None,
            enabled: false,
        }
    }

    /// Call while the connect form is visible: scans on first sight and then
    /// periodically, so a Mac that wakes up appears without a click.
    pub fn tick(&mut self) {
        if self
            .last_scan
            .is_none_or(|last| last.elapsed() >= RESCAN_AFTER)
        {
            self.refresh();
        }
    }

    pub fn refresh(&mut self) {
        if !self.enabled {
            return;
        }
        {
            let mut state = lock(&self.shared);
            if state.scanning {
                return;
            }
            state.scanning = true;
        }
        self.last_scan = Some(Instant::now());
        let shared = self.shared.clone();
        let repaint = self.repaint.clone();
        let spawned = std::thread::Builder::new()
            .name("mac-discovery".into())
            .spawn(move || {
                let result = scan();
                let mut state = lock(&shared);
                state.scanning = false;
                state.scanned = true;
                match result {
                    Ok(macs) => {
                        state.macs = macs;
                        state.error = None;
                    }
                    Err(error) => state.error = Some(format!("Network search failed: {error}")),
                }
                drop(state);
                repaint();
            });
        if spawned.is_err() {
            let mut state = lock(&self.shared);
            state.scanning = false;
            state.error = Some("Network search could not start.".into());
        }
    }

    pub fn snapshot(&self) -> Snapshot {
        lock(&self.shared).clone()
    }
}

fn lock(shared: &Mutex<Snapshot>) -> std::sync::MutexGuard<'_, Snapshot> {
    shared
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn scan() -> io::Result<Vec<NearbyMac>> {
    let sockets: Vec<UdpSocket> = interface_addresses()
        .into_iter()
        .filter_map(|ip| open(ip).ok())
        .collect();
    if sockets.is_empty() {
        return Err(io::Error::other("no usable network interface"));
    }
    let mut collector = Collector::default();
    let mut buffer = vec![0u8; MAX_PACKET];
    let started = Instant::now();
    let mut sent = 0;
    while started.elapsed() < SCAN_TIME {
        if SEND_AT_MS
            .get(sent)
            .is_some_and(|&at| started.elapsed() >= Duration::from_millis(at))
        {
            let query = dns::query(&collector.follow_up());
            for socket in &sockets {
                let _ = socket.send_to(&query, MDNS);
            }
            sent += 1;
        }
        for socket in &sockets {
            // Windows reports ICMP errors for earlier sends as recv errors;
            // those and WouldBlock end this socket's turn.
            while let Ok((len, from)) = socket.recv_from(&mut buffer) {
                if let SocketAddr::V4(from) = from {
                    if from.port() == MDNS.port() {
                        if let Some(records) = dns::parse(&buffer[..len]) {
                            collector.add(records, *from.ip());
                        }
                    }
                }
            }
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    Ok(collector.macs())
}

fn open(interface: Ipv4Addr) -> io::Result<UdpSocket> {
    use socket2::{Domain, Protocol, Socket, Type};
    let socket = Socket::new(Domain::IPV4, Type::DGRAM, Some(Protocol::UDP))?;
    socket.bind(&SocketAddrV4::new(interface, 0).into())?;
    if !interface.is_unspecified() {
        socket.set_multicast_if_v4(&interface)?;
    }
    socket.set_multicast_ttl_v4(255)?;
    socket.set_nonblocking(true)?;
    Ok(socket.into())
}

/// Active IPv4 addresses to query from, one socket each, so a Mac is found
/// even when the default multicast route points at a VPN or virtual adapter.
#[cfg(windows)]
fn interface_addresses() -> Vec<Ipv4Addr> {
    let mut found = windows_adapters::ipv4_addresses().unwrap_or_default();
    found.truncate(MAX_INTERFACES);
    if found.is_empty() {
        found.push(Ipv4Addr::UNSPECIFIED);
    }
    found
}

#[cfg(windows)]
mod windows_adapters {
    use std::net::Ipv4Addr;
    use windows_sys::Win32::{
        Foundation::{ERROR_BUFFER_OVERFLOW, NO_ERROR},
        NetworkManagement::{
            IpHelper::{
                GetAdaptersAddresses, GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_DNS_SERVER,
                GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IP_ADAPTER_ADDRESSES_LH,
                IP_ADAPTER_UNICAST_ADDRESS_LH,
            },
            Ndis::IfOperStatusUp,
        },
        Networking::WinSock::{AF_INET, SOCKADDR_IN},
    };

    /// IPv4 addresses of adapters that are up, excluding loopback.
    pub fn ipv4_addresses() -> Option<Vec<Ipv4Addr>> {
        let storage = adapter_list()?;
        let mut found = Vec::new();
        let mut adapter = storage.as_ptr().cast::<IP_ADAPTER_ADDRESSES_LH>();
        // SAFETY: the list lives inside `storage`, as returned by a
        // successful GetAdaptersAddresses call, and `storage` outlives it.
        while let Some(entry) = unsafe { adapter.as_ref() } {
            if entry.OperStatus == IfOperStatusUp && entry.IfType != IF_TYPE_SOFTWARE_LOOPBACK {
                // SAFETY: as above; the unicast list is part of `storage`.
                unsafe { push_unicast(entry.FirstUnicastAddress, &mut found) };
            }
            adapter = entry.Next.cast_const();
        }
        Some(found)
    }

    /// Calls GetAdaptersAddresses, growing the buffer when it asks to.
    fn adapter_list() -> Option<Vec<u64>> {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER;
        let mut size: u32 = 16 * 1024;
        for _ in 0..3 {
            // u64 storage keeps the adapter structures 8-byte aligned.
            let mut storage = vec![0u64; (size as usize).div_ceil(8)];
            // SAFETY: `storage` is writable for `size` bytes; the API only
            // writes within `size`.
            let status = unsafe {
                GetAdaptersAddresses(
                    AF_INET as u32,
                    flags,
                    std::ptr::null(),
                    storage.as_mut_ptr().cast(),
                    &mut size,
                )
            };
            match status {
                NO_ERROR => return Some(storage),
                ERROR_BUFFER_OVERFLOW if size as usize <= 1024 * 1024 => continue,
                _ => return None,
            }
        }
        None
    }

    /// # Safety
    /// `unicast` must be null or the head of a valid unicast address list.
    unsafe fn push_unicast(
        mut unicast: *mut IP_ADAPTER_UNICAST_ADDRESS_LH,
        found: &mut Vec<Ipv4Addr>,
    ) {
        while let Some(address) = unsafe { unicast.as_ref() } {
            let raw = address.Address.lpSockaddr;
            if !raw.is_null() && unsafe { (*raw).sa_family } == AF_INET {
                let sin = unsafe { &*raw.cast::<SOCKADDR_IN>() };
                let ip = Ipv4Addr::from(unsafe { sin.sin_addr.S_un.S_addr }.to_ne_bytes());
                if !ip.is_loopback() && !found.contains(&ip) {
                    found.push(ip);
                }
            }
            unicast = address.Next;
        }
    }
}

/// Other platforms (development builds) use the default multicast route.
#[cfg(not(windows))]
fn interface_addresses() -> Vec<Ipv4Addr> {
    vec![Ipv4Addr::UNSPECIFIED]
}

/// Joins the answers of one scan into a list of Macs.
#[derive(Default)]
struct Collector {
    /// `_rfb._tcp` service instances by name key.
    instances: BTreeMap<String, Name>,
    /// SRV port and target host by instance key.
    services: HashMap<String, (u16, Name)>,
    /// A records by host key.
    hosts: HashMap<String, Vec<Ipv4Addr>>,
    /// Model identifier by lower-cased instance label.
    models: HashMap<String, String>,
    /// Address that answered for each instance.
    sources: HashMap<String, Ipv4Addr>,
}

fn is_rfb_instance(name: &[String]) -> bool {
    name.len() == 4 && dns::key(&name[1..]) == dns::key(&rfb_service())
}

impl Collector {
    fn add(&mut self, records: Vec<Record>, source: Ipv4Addr) {
        for record in records {
            if record.ttl == 0 {
                continue; // goodbye announcement
            }
            match record.data {
                Data::Ptr(target)
                    if dns::key(&record.name) == dns::key(&rfb_service())
                        && is_rfb_instance(&target) =>
                {
                    self.instance(target, source);
                }
                Data::Srv { port, target } if is_rfb_instance(&record.name) => {
                    let key = dns::key(&record.name);
                    if self.services.len() < MAX_ENTRIES || self.services.contains_key(&key) {
                        self.services.insert(key, (port, target));
                    }
                    self.instance(record.name, source);
                }
                Data::A(ip) => {
                    let key = dns::key(&record.name);
                    if self.hosts.len() >= MAX_ENTRIES && !self.hosts.contains_key(&key) {
                        continue;
                    }
                    let list = self.hosts.entry(key).or_default();
                    if !list.contains(&ip) && list.len() < MAX_ADDRESSES {
                        list.push(ip);
                    }
                }
                Data::Txt(strings)
                    if record.name.len() == 4
                        && dns::key(&record.name[1..])
                            == dns::key(&dns::name(&["_device-info", "_tcp", "local"])) =>
                {
                    let model = strings.iter().find_map(|s| {
                        s.strip_prefix(b"model=")
                            .map(|v| String::from_utf8_lossy(v).into_owned())
                    });
                    if let Some(model) = model {
                        if self.models.len() < MAX_ENTRIES {
                            self.models
                                .insert(record.name[0].to_ascii_lowercase(), model);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn instance(&mut self, name: Name, source: Ipv4Addr) {
        let key = dns::key(&name);
        if self.instances.len() >= MAX_ENTRIES && !self.instances.contains_key(&key) {
            return;
        }
        self.sources.entry(key.clone()).or_insert(source);
        self.instances.insert(key, name);
    }

    /// The next query: the service browse plus whatever details are missing.
    fn follow_up(&self) -> Vec<(Name, u16)> {
        let mut questions = vec![(rfb_service(), dns::TYPE_PTR)];
        for (key, instance) in &self.instances {
            match self.services.get(key) {
                None => questions.push((instance.clone(), dns::TYPE_SRV)),
                Some((_, target)) if !self.hosts.contains_key(&dns::key(target)) => {
                    questions.push((target.clone(), dns::TYPE_A));
                }
                Some(_) => {}
            }
            if !self.models.contains_key(&instance[0].to_ascii_lowercase()) {
                let mut info = vec![instance[0].clone()];
                info.extend(dns::name(&["_device-info", "_tcp", "local"]));
                questions.push((info, dns::TYPE_TXT));
            }
        }
        questions.truncate(MAX_QUESTIONS);
        questions
    }

    fn macs(&self) -> Vec<NearbyMac> {
        let mut macs: Vec<NearbyMac> = self
            .instances
            .iter()
            .filter_map(|(key, instance)| {
                let (port, target) = self.services.get(key)?;
                let source = *self.sources.get(key)?;
                let known = self
                    .hosts
                    .get(&dns::key(target))
                    .map(Vec::as_slice)
                    .unwrap_or_default();
                let address = if known.is_empty() || known.contains(&source) {
                    source
                } else {
                    known
                        .iter()
                        .copied()
                        .find(|ip| !ip.is_link_local())
                        .unwrap_or(known[0])
                };
                Some(NearbyMac {
                    name: clean(&instance[0]),
                    host: clean(&target.join(".")),
                    address,
                    port: *port,
                    model: self
                        .models
                        .get(&instance[0].to_ascii_lowercase())
                        .map(|id| model_family(id).to_owned()),
                })
            })
            .collect();
        macs.sort_by(|a, b| {
            a.name
                .to_lowercase()
                .cmp(&b.name.to_lowercase())
                .then(a.address.cmp(&b.address))
        });
        let mut seen = std::collections::HashSet::new();
        macs.retain(|mac| seen.insert((mac.address, mac.port)));
        macs.truncate(MAX_MACS);
        macs
    }
}

/// Network-supplied text is shown verbatim, minus control characters.
fn clean(text: &str) -> String {
    text.chars().filter(|c| !c.is_control()).take(80).collect()
}

/// Maps an Apple model identifier such as `Macmini9,1` to its family name.
pub fn model_family(identifier: &str) -> &'static str {
    const FAMILIES: [(&str, &str); 8] = [
        ("MacBookPro", "MacBook Pro"),
        ("MacBookAir", "MacBook Air"),
        ("MacBook", "MacBook"),
        ("Macmini", "Mac mini"),
        ("MacPro", "Mac Pro"),
        ("iMacPro", "iMac Pro"),
        ("iMac", "iMac"),
        ("VirtualMac", "Virtual Mac"),
    ];
    FAMILIES
        .iter()
        .find(|(prefix, _)| {
            identifier
                .strip_prefix(prefix)
                .is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_digit()))
        })
        .map(|(_, family)| *family)
        .unwrap_or("Mac")
}

#[cfg(test)]
mod tests {
    use super::dns::tests::Writer;
    use super::*;

    const SOURCE: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 10);

    fn full_answer() -> Vec<u8> {
        Writer::default()
            .ptr(
                &["_rfb", "_tcp", "local"],
                &["Studio", "_rfb", "_tcp", "local"],
            )
            .srv(
                &["Studio", "_rfb", "_tcp", "local"],
                5900,
                &["studio", "local"],
            )
            .a(&["studio", "local"], [192, 0, 2, 10])
            .txt(
                &["Studio", "_device-info", "_tcp", "local"],
                &["model=Macmini9,1"],
            )
            .finish()
    }

    #[test]
    fn complete_answer_yields_one_mac() {
        let mut collector = Collector::default();
        collector.add(dns::parse(&full_answer()).unwrap(), SOURCE);
        assert_eq!(
            collector.macs(),
            vec![NearbyMac {
                name: "Studio".into(),
                host: "studio.local".into(),
                address: SOURCE,
                port: 5900,
                model: Some("Mac mini".into()),
            }]
        );
        assert_eq!(collector.follow_up(), vec![(rfb_service(), dns::TYPE_PTR)]);
    }

    #[test]
    fn partial_answers_ask_for_missing_details() {
        let mut collector = Collector::default();
        let ptr_only = Writer::default()
            .ptr(
                &["_rfb", "_tcp", "local"],
                &["Studio", "_rfb", "_tcp", "local"],
            )
            .finish();
        collector.add(dns::parse(&ptr_only).unwrap(), SOURCE);
        assert!(collector.macs().is_empty());
        let kinds: Vec<u16> = collector.follow_up().iter().map(|q| q.1).collect();
        assert_eq!(kinds, vec![dns::TYPE_PTR, dns::TYPE_SRV, dns::TYPE_TXT]);

        let srv = Writer::default()
            .srv(
                &["Studio", "_rfb", "_tcp", "local"],
                5901,
                &["studio", "local"],
            )
            .finish();
        collector.add(dns::parse(&srv).unwrap(), SOURCE);
        assert!(collector
            .follow_up()
            .contains(&(dns::name(&["studio", "local"]), dns::TYPE_A)));
        // Without an A record the responder's own address is used.
        let mac = &collector.macs()[0];
        assert_eq!(
            (mac.address, mac.port, mac.model.as_deref()),
            (SOURCE, 5901, None)
        );
    }

    #[test]
    fn prefers_routable_address_when_answer_came_from_elsewhere() {
        let packet = Writer::default()
            .srv(
                &["Studio", "_rfb", "_tcp", "local"],
                5900,
                &["studio", "local"],
            )
            .a(&["studio", "local"], [169, 254, 3, 4])
            .a(&["studio", "local"], [198, 51, 100, 7])
            .finish();
        let mut collector = Collector::default();
        collector.add(dns::parse(&packet).unwrap(), SOURCE);
        assert_eq!(collector.macs()[0].address, Ipv4Addr::new(198, 51, 100, 7));
    }

    #[test]
    fn ignores_goodbyes_and_other_services() {
        let packet = Writer::default()
            .record(
                &["_rfb", "_tcp", "local"],
                dns::TYPE_PTR,
                0,
                b"\x04Gone\x04_rfb\x04_tcp\x05local\x00",
            )
            .ptr(
                &["_ssh", "_tcp", "local"],
                &["Studio", "_ssh", "_tcp", "local"],
            )
            .srv(
                &["Studio", "_ssh", "_tcp", "local"],
                22,
                &["studio", "local"],
            )
            .finish();
        let mut collector = Collector::default();
        collector.add(dns::parse(&packet).unwrap(), SOURCE);
        assert!(collector.instances.is_empty());
        assert!(collector.macs().is_empty());
    }

    #[test]
    fn names_are_case_insensitive_and_sorted() {
        let packet = Writer::default()
            .srv(&["zeta", "_RFB", "_TCP", "LOCAL"], 5900, &["z", "local"])
            .srv(&["Alpha", "_rfb", "_tcp", "local"], 5900, &["a", "local"])
            .a(&["A", "LOCAL"], [198, 51, 100, 1])
            .a(&["z", "local"], [198, 51, 100, 2])
            .finish();
        let mut collector = Collector::default();
        collector.add(dns::parse(&packet).unwrap(), Ipv4Addr::new(203, 0, 113, 9));
        let names: Vec<_> = collector
            .macs()
            .into_iter()
            .map(|m| (m.name, m.address))
            .collect();
        assert_eq!(
            names,
            vec![
                ("Alpha".into(), Ipv4Addr::new(198, 51, 100, 1)),
                ("zeta".into(), Ipv4Addr::new(198, 51, 100, 2)),
            ]
        );
    }

    #[test]
    fn collector_bounds_hold_under_flood() {
        let mut collector = Collector::default();
        for batch in 0..4 {
            let mut writer = Writer::default();
            for i in 0..60 {
                let label = format!("Mac {batch}-{i}");
                writer = writer.srv(&[&label, "_rfb", "_tcp", "local"], 5900, &["h", "local"]);
            }
            collector.add(dns::parse(&writer.finish()).unwrap(), SOURCE);
        }
        assert!(collector.instances.len() <= MAX_ENTRIES);
        assert!(collector.follow_up().len() <= MAX_QUESTIONS);
        // Every flood entry points at the same address, so they collapse.
        assert_eq!(collector.macs().len(), 1);
    }

    #[test]
    fn strips_control_characters_from_names() {
        let packet = Writer::default()
            .srv(
                &["Bad\u{1b}[2JMac", "_rfb", "_tcp", "local"],
                5900,
                &["h", "local"],
            )
            .finish();
        let mut collector = Collector::default();
        collector.add(dns::parse(&packet).unwrap(), SOURCE);
        assert_eq!(collector.macs()[0].name, "Bad[2JMac");
    }

    /// Replies captured from Avahi (a real mDNS responder) advertising two
    /// test services, answering this module's own queries: the first browse,
    /// then the follow-up asking for SRV, device-info TXT and A records.
    /// Host "vm", address 192.0.2.2 (RFC 5737 documentation range).
    const AVAHI_BROWSE: &[&str] = &[
        "000084000001000700000000045f726662045f746370056c6f63616c00000c8001c00c000c00010000000a00",
        "100d54657374204d6163206d696e69c00cc02d001000010000000a000100c02d002100010000000a000b0000",
        "0000170c02766dc016c05c000100010000000a0004c0000202c00c000c00010000000a000d0a5365636f6e64",
        "204d6163c00cc07d001000010000000a000100c07d002100010000000a000800000000170dc05c",
    ];
    const AVAHI_FOLLOW_UP: &[&str] = &[
        "000084000006000800000000045f726662045f746370056c6f63616c00000c80010a5365636f6e64204d6163",
        "c00c002180010d54657374204d6163206d696e69c00c002180010a5365636f6e64204d61630c5f6465766963",
        "652d696e666fc011001080010d54657374204d6163206d696e69c0510010800102766dc01600018001c07800",
        "0100010000000a0004c0000202c064001000010000000a0011106d6f64656c3d4d61636d696e69392c31c032",
        "002100010000000a000800000000170cc078c021002100010000000a000800000000170dc078c00c000c0001",
        "0000000a0002c032c032001000010000000a000100c00c000c00010000000a0002c021c02100100001000000",
        "0a000100",
    ];
    const AVAHI_HOST: Ipv4Addr = Ipv4Addr::new(192, 0, 2, 2);

    fn hex(parts: &[&str]) -> Vec<u8> {
        let text = parts.concat();
        (0..text.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&text[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn real_responder_browse_reply() {
        let records = dns::parse(&hex(AVAHI_BROWSE)).expect("Avahi browse reply");
        assert_eq!(records.len(), 7);
        let mut collector = Collector::default();
        collector.add(records, AVAHI_HOST);
        let found: Vec<_> = collector
            .macs()
            .into_iter()
            .map(|m| (m.name, m.host, m.address, m.port, m.model))
            .collect();
        assert_eq!(
            found,
            vec![
                (
                    "Second Mac".into(),
                    "vm.local".into(),
                    AVAHI_HOST,
                    5901,
                    None
                ),
                (
                    "Test Mac mini".into(),
                    "vm.local".into(),
                    AVAHI_HOST,
                    5900,
                    None
                ),
            ]
        );
        // Avahi sends no device-info unasked, so the next query must ask.
        let txt: Vec<_> = collector
            .follow_up()
            .into_iter()
            .filter(|q| q.1 == dns::TYPE_TXT)
            .map(|q| q.0[0].clone())
            .collect();
        assert_eq!(
            txt,
            vec!["Second Mac".to_owned(), "Test Mac mini".to_owned()]
        );
    }

    #[test]
    fn real_responder_follow_up_adds_model() {
        let mut collector = Collector::default();
        collector.add(dns::parse(&hex(AVAHI_BROWSE)).unwrap(), AVAHI_HOST);
        let follow_up = dns::parse(&hex(AVAHI_FOLLOW_UP)).expect("Avahi follow-up reply");
        assert_eq!(follow_up.len(), 8);
        collector.add(follow_up, AVAHI_HOST);
        let models: Vec<_> = collector.macs().into_iter().map(|m| m.model).collect();
        assert_eq!(models, vec![None, Some("Mac mini".to_owned())]);
        // Everything known: only the periodic browse remains, plus the
        // device-info the second service never advertised.
        assert_eq!(collector.follow_up().len(), 2);
    }

    #[test]
    fn real_responder_replies_survive_truncation_and_corruption() {
        for packet in [hex(AVAHI_BROWSE), hex(AVAHI_FOLLOW_UP)] {
            for end in 0..packet.len() {
                assert!(dns::parse(&packet[..end]).is_none(), "accepted {end} bytes");
            }
            for at in 12..packet.len() {
                let mut bad = packet.clone();
                bad[at] ^= 0xff;
                if let Some(records) = dns::parse(&bad) {
                    let mut collector = Collector::default();
                    collector.add(records, AVAHI_HOST);
                    assert!(collector.macs().len() <= 2);
                }
            }
        }
    }

    /// Live check on a real network (no credentials, no connection):
    /// `cargo test -p macvnc-app scan_local_network -- --ignored --nocapture`
    #[test]
    #[ignore = "sends multicast DNS queries on the local network"]
    fn scan_local_network() {
        let macs = scan().expect("scan");
        for mac in &macs {
            println!("{mac:?}");
        }
        println!("{} Mac(s) found", macs.len());
    }

    #[test]
    fn model_families() {
        for (id, family) in [
            ("Macmini9,1", "Mac mini"),
            ("MacBookPro18,3", "MacBook Pro"),
            ("MacBookAir10,1", "MacBook Air"),
            ("MacBook10,1", "MacBook"),
            ("iMac21,1", "iMac"),
            ("iMacPro1,1", "iMac Pro"),
            ("MacPro7,1", "Mac Pro"),
            ("Mac14,3", "Mac"),
            ("VirtualMac2,1", "Virtual Mac"),
            ("", "Mac"),
        ] {
            assert_eq!(model_family(id), family, "{id}");
        }
    }
}
