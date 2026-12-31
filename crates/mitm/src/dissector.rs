use chrono::Utc;
use serde::{Deserialize, Serialize};
use std::collections::VecDeque;
use std::net::{Ipv4Addr, Ipv6Addr};

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW_ALT: u32 = 12;
pub const LINKTYPE_RAW: u32 = 101;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DissectedLayer {
    pub name: String,
    pub fields: Vec<(String, String)>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PacketRecord {
    pub id: u64,
    pub timestamp_ms: i64,
    pub source: String,
    pub process_name: String,
    pub process_path: String,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub remote_host: String,
    pub l3_proto: String,
    pub l4_proto: String,
    pub app_proto: String,
    pub tcp_flags: String,
    pub is_error: bool,
    pub length: usize,
    pub rule_chain: String,
    pub info: String,
    pub layers: Vec<DissectedLayer>,
    pub raw_ip_bytes: Vec<u8>,
}

impl PacketRecord {
    pub fn display_destination(&self) -> String {
        if !self.remote_host.is_empty() && self.remote_host != self.dst_ip {
            if self.dst_port > 0 {
                format!("{}:{}", self.remote_host, self.dst_port)
            } else {
                self.remote_host.clone()
            }
        } else if self.dst_port > 0 {
            format!("{}:{}", self.dst_ip, self.dst_port)
        } else {
            self.dst_ip.clone()
        }
    }

    pub fn display_source(&self) -> String {
        if self.src_port > 0 {
            format!("{}:{}", self.src_ip, self.src_port)
        } else {
            self.src_ip.clone()
        }
    }
}

pub struct PacketStore {
    max_entries: usize,
    next_id: u64,
    entries: VecDeque<PacketRecord>,
}

impl PacketStore {
    pub fn new(max_entries: usize) -> Self {
        Self {
            max_entries: max_entries.max(64),
            next_id: 1,
            entries: VecDeque::new(),
        }
    }

    pub fn push(&mut self, mut pkt: PacketRecord) -> u64 {
        let id = self.next_id;
        self.next_id += 1;
        pkt.id = id;
        if pkt.timestamp_ms == 0 {
            pkt.timestamp_ms = Utc::now().timestamp_millis();
        }
        self.entries.push_front(pkt);
        while self.entries.len() > self.max_entries {
            self.entries.pop_back();
        }
        id
    }

    pub fn entries(&self) -> Vec<PacketRecord> {
        self.entries.iter().cloned().collect()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Exports stored packets as a standard libpcap (`.pcap`) binary file
    /// with `LINKTYPE_RAW = 101`, directly openable in Wireshark.
    pub fn export_pcap(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.entries.len() * 128);
        // Global header (24 bytes, little-endian)
        out.extend_from_slice(&0xa1b2c3d4u32.to_le_bytes()); // magic_number
        out.extend_from_slice(&2u16.to_le_bytes()); // version_major
        out.extend_from_slice(&4u16.to_le_bytes()); // version_minor
        out.extend_from_slice(&0i32.to_le_bytes()); // thiszone
        out.extend_from_slice(&0u32.to_le_bytes()); // sigfigs
        out.extend_from_slice(&65535u32.to_le_bytes()); // snaplen
        out.extend_from_slice(&LINKTYPE_RAW.to_le_bytes()); // network = LINKTYPE_RAW (101)

        // Write packets chronologically (oldest -> newest)
        for pkt in self.entries.iter().rev() {
            if pkt.raw_ip_bytes.is_empty() {
                continue;
            }
            let ts_ms = pkt.timestamp_ms.max(0) as u64;
            let ts_sec = (ts_ms / 1000) as u32;
            let ts_usec = ((ts_ms % 1000) * 1000) as u32;
            let incl_len = pkt.raw_ip_bytes.len().min(65535) as u32;
            let orig_len = pkt.length.max(pkt.raw_ip_bytes.len()).min(u32::MAX as usize) as u32;

            out.extend_from_slice(&ts_sec.to_le_bytes());
            out.extend_from_slice(&ts_usec.to_le_bytes());
            out.extend_from_slice(&incl_len.to_le_bytes());
            out.extend_from_slice(&orig_len.to_le_bytes());
            out.extend_from_slice(&pkt.raw_ip_bytes[..incl_len as usize]);
        }

        out
    }
}

/// Dissects a raw packet captured from `utun` / Ethernet / raw IP into a structured `PacketRecord`.
pub fn dissect_raw_packet(raw: &[u8], link_type: u32) -> Option<PacketRecord> {
    let ip_bytes = strip_link_header(raw, link_type)?;
    if ip_bytes.is_empty() {
        return None;
    }

    let version = ip_bytes[0] >> 4;
    let (l3_proto, src_ip, dst_ip, l4_num, l3_len, ttl_or_hop, l4_slice, l3_fields) = match version {
        4 => {
            if ip_bytes.len() < 20 {
                return None;
            }
            let ihl = ((ip_bytes[0] & 0x0f) as usize) * 4;
            if ihl < 20 || ip_bytes.len() < ihl {
                return None;
            }
            let total_len = u16::from_be_bytes([ip_bytes[2], ip_bytes[3]]) as usize;
            let ttl = ip_bytes[8];
            let proto = ip_bytes[9];
            let src = Ipv4Addr::new(ip_bytes[12], ip_bytes[13], ip_bytes[14], ip_bytes[15]);
            let dst = Ipv4Addr::new(ip_bytes[16], ip_bytes[17], ip_bytes[18], ip_bytes[19]);
            let effective_end = if total_len >= ihl && total_len <= ip_bytes.len() {
                total_len
            } else {
                ip_bytes.len()
            };
            let fields = vec![
                ("版本".into(), "IPv4".into()),
                ("头部长度".into(), format!("{} B", ihl)),
                ("总长度".into(), format!("{} B", total_len.max(ip_bytes.len()))),
                ("源 IP".into(), src.to_string()),
                ("目标 IP".into(), dst.to_string()),
                ("TTL".into(), ttl.to_string()),
                ("上层协议号".into(), format!("{} ({})", proto, ip_proto_name(proto))),
            ];
            (
                "IPv4".to_string(),
                src.to_string(),
                dst.to_string(),
                proto,
                total_len.max(ip_bytes.len()),
                ttl,
                &ip_bytes[ihl..effective_end],
                fields,
            )
        }
        6 => {
            if ip_bytes.len() < 40 {
                return None;
            }
            let payload_len = u16::from_be_bytes([ip_bytes[4], ip_bytes[5]]) as usize;
            let next_hdr = ip_bytes[6];
            let hop_limit = ip_bytes[7];
            let src_oct: [u8; 16] = ip_bytes[8..24].try_into().ok()?;
            let dst_oct: [u8; 16] = ip_bytes[24..40].try_into().ok()?;
            let src = Ipv6Addr::from(src_oct);
            let dst = Ipv6Addr::from(dst_oct);
            let total_len = 40 + payload_len;
            let fields = vec![
                ("版本".into(), "IPv6".into()),
                ("负载长度".into(), format!("{} B", payload_len)),
                ("源 IP".into(), src.to_string()),
                ("目标 IP".into(), dst.to_string()),
                ("Hop Limit".into(), hop_limit.to_string()),
                ("Next Header".into(), format!("{} ({})", next_hdr, ip_proto_name(next_hdr))),
            ];
            (
                "IPv6".to_string(),
                src.to_string(),
                dst.to_string(),
                next_hdr,
                total_len.max(ip_bytes.len()),
                hop_limit,
                &ip_bytes[40..],
                fields,
            )
        }
        _ => return None,
    };
    let _ = ttl_or_hop;

    let mut src_port: u16 = 0;
    let mut dst_port: u16 = 0;
    let mut tcp_flags = String::new();
    let mut is_error = false;
    let mut l4_proto = ip_proto_name(l4_num).to_string();
    let mut app_proto = l4_proto.clone();
    let mut remote_host = String::new();
    let info;
    let mut l4_layer = DissectedLayer {
        name: format!("Transport ({})", l4_proto),
        fields: Vec::new(),
    };

    match l4_num {
        6 if l4_slice.len() >= 20 => {
            l4_proto = "TCP".into();
            src_port = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            dst_port = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
            let seq = u32::from_be_bytes([l4_slice[4], l4_slice[5], l4_slice[6], l4_slice[7]]);
            let ack = u32::from_be_bytes([l4_slice[8], l4_slice[9], l4_slice[10], l4_slice[11]]);
            let data_off = ((l4_slice[12] >> 4) as usize) * 4;
            let flags_byte = l4_slice[13];
            let window = u16::from_be_bytes([l4_slice[14], l4_slice[15]]);
            tcp_flags = format_tcp_flags(flags_byte);
            is_error = (flags_byte & 0x04) != 0; // RST

            let payload = if data_off >= 20 && l4_slice.len() >= data_off {
                &l4_slice[data_off..]
            } else {
                &[]
            };

            l4_layer = DissectedLayer {
                name: "Transmission Control Protocol (TCP)".into(),
                fields: vec![
                    ("源端口".into(), src_port.to_string()),
                    ("目标端口".into(), dst_port.to_string()),
                    ("序列号 (Seq)".into(), seq.to_string()),
                    ("确认号 (Ack)".into(), ack.to_string()),
                    ("标志位 (Flags)".into(), if tcp_flags.is_empty() { "NONE".into() } else { tcp_flags.clone() }),
                    ("窗口大小 (Window)".into(), window.to_string()),
                    ("TCP 负载长度".into(), format!("{} B", payload.len())),
                ],
            };

            app_proto = "TCP".into();
            if let Some(sni) = extract_tls_sni(payload) {
                app_proto = "TLS".into();
                remote_host = sni.clone();
                info = format!(
                    "{} → {} [{}] Client Hello (SNI={}) Len={}",
                    src_port,
                    dst_port,
                    tcp_flags,
                    sni,
                    payload.len()
                );
            } else if payload.len() >= 5 && payload[0] == 0x16 && payload[1] == 0x03 {
                app_proto = "TLS".into();
                info = format!(
                    "{} → {} [{}] TLS Handshake Len={}",
                    src_port,
                    dst_port,
                    tcp_flags,
                    payload.len()
                );
            } else if payload.len() >= 5 && payload[0] == 0x17 && payload[1] == 0x03 {
                app_proto = "TLS".into();
                info = format!(
                    "{} → {} [{}] Application Data Len={}",
                    src_port,
                    dst_port,
                    tcp_flags,
                    payload.len()
                );
            } else if let Some((line, host)) = extract_http_summary(payload) {
                app_proto = "HTTP".into();
                if let Some(h) = host {
                    remote_host = h;
                }
                if line.starts_with("HTTP/1.") && (line.contains(" 4") || line.contains(" 5")) {
                    is_error = true;
                }
                info = line;
            } else if payload.starts_with(b"SSH-2.0-") {
                app_proto = "SSH".into();
                let banner = String::from_utf8_lossy(payload)
                    .lines()
                    .next()
                    .unwrap_or("SSH-2.0")
                    .to_string();
                info = banner;
            } else {
                info = format!(
                    "{} → {} [{}] Seq={} Ack={} Win={} Len={}",
                    src_port,
                    dst_port,
                    if tcp_flags.is_empty() { "-" } else { &tcp_flags },
                    seq,
                    ack,
                    window,
                    payload.len()
                );
            }
        }
        17 if l4_slice.len() >= 8 => {
            l4_proto = "UDP".into();
            src_port = u16::from_be_bytes([l4_slice[0], l4_slice[1]]);
            dst_port = u16::from_be_bytes([l4_slice[2], l4_slice[3]]);
            let udp_len = u16::from_be_bytes([l4_slice[4], l4_slice[5]]) as usize;
            let payload = &l4_slice[8..];

            l4_layer = DissectedLayer {
                name: "User Datagram Protocol (UDP)".into(),
                fields: vec![
                    ("源端口".into(), src_port.to_string()),
                    ("目标端口".into(), dst_port.to_string()),
                    ("UDP 长度".into(), format!("{} B", udp_len)),
                    ("负载长度".into(), format!("{} B", payload.len())),
                ],
            };

            if (src_port == 53 || dst_port == 53) && payload.len() >= 12 {
                app_proto = "DNS".into();
                let tx_id = u16::from_be_bytes([payload[0], payload[1]]);
                let is_resp = (payload[2] & 0x80) != 0;
                let rcode = payload[3] & 0x0f;
                if is_resp && rcode != 0 {
                    is_error = true;
                }
                let qname = parse_dns_qname(payload, 12).unwrap_or_default();
                if !qname.is_empty() {
                    remote_host = qname.clone();
                }
                info = format!(
                    "Standard {} 0x{:04x} {}",
                    if is_resp { "response" } else { "query" },
                    tx_id,
                    if qname.is_empty() { "<unknown>" } else { &qname }
                );
            } else if (src_port == 443 || dst_port == 443)
                && payload.first().map(|b| (*b & 0x80) != 0).unwrap_or(false)
            {
                app_proto = "QUIC".into();
                let ver = if payload.len() >= 5 {
                    u32::from_be_bytes([payload[1], payload[2], payload[3], payload[4]])
                } else {
                    0
                };
                info = format!(
                    "{} → {} QUIC Long Header v0x{:08x} Len={}",
                    src_port,
                    dst_port,
                    ver,
                    payload.len()
                );
            } else if src_port == 443 || dst_port == 443 {
                app_proto = "QUIC".into();
                info = format!("{} → {} QUIC Short Header Len={}", src_port, dst_port, payload.len());
            } else {
                app_proto = "UDP".into();
                info = format!("{} → {} Len={}", src_port, dst_port, payload.len());
            }
        }
        1 | 58 if l4_slice.len() >= 2 => {
            l4_proto = if l4_num == 58 { "ICMPv6".into() } else { "ICMP".into() };
            app_proto = l4_proto.clone();
            let icmp_type = l4_slice[0];
            let icmp_code = l4_slice[1];
            if l4_num == 1 && (icmp_type == 3 || icmp_type == 11) {
                is_error = true;
            }
            let desc = match (l4_num, icmp_type) {
                (1, 0) => "Echo (ping) reply",
                (1, 8) => "Echo (ping) request",
                (1, 3) => "Destination unreachable",
                (1, 11) => "Time-to-live exceeded",
                (58, 128) => "Echo request",
                (58, 129) => "Echo reply",
                _ => "Control message",
            };
            info = format!("{} (type={}, code={})", desc, icmp_type, icmp_code);
            l4_layer = DissectedLayer {
                name: format!("Internet Control Message Protocol ({})", l4_proto),
                fields: vec![
                    ("Type".into(), icmp_type.to_string()),
                    ("Code".into(), icmp_code.to_string()),
                    ("描述".into(), desc.into()),
                ],
            };
        }
        _ => {
            info = format!("{} → {} ({})", src_ip, dst_ip, l4_proto);
        }
    }

    let source = "TUN (utun)".to_string();
    let frame_layer = DissectedLayer {
        name: "Frame & 应用归属".into(),
        fields: vec![
            ("抓包来源".into(), source.clone()),
            ("帧长度".into(), format!("{} B", l3_len)),
            ("归属应用".into(), "待关联".into()),
            ("进程路径".into(), "-".into()),
        ],
    };
    let l3_layer = DissectedLayer {
        name: format!("Internet Protocol ({})", l3_proto),
        fields: l3_fields,
    };
    let app_layer = DissectedLayer {
        name: "Application & 代理路由".into(),
        fields: vec![
            ("应用层协议".into(), app_proto.clone()),
            (
                "目标域名 / SNI".into(),
                if remote_host.is_empty() {
                    "-".into()
                } else {
                    remote_host.clone()
                },
            ),
            ("命中规则与出站".into(), "-".into()),
            ("摘要".into(), info.clone()),
        ],
    };

    Some(PacketRecord {
        id: 0,
        timestamp_ms: Utc::now().timestamp_millis(),
        source,
        process_name: "System".into(),
        process_path: String::new(),
        src_ip,
        src_port,
        dst_ip,
        dst_port,
        remote_host,
        l3_proto,
        l4_proto,
        app_proto,
        tcp_flags,
        is_error,
        length: l3_len,
        rule_chain: String::new(),
        info,
        layers: vec![frame_layer, l3_layer, l4_layer, app_layer],
        raw_ip_bytes: ip_bytes.to_vec(),
    })
}

/// Enriches a dissected packet with process attribution, sniffed domain, and proxy route chain.
pub fn enrich_packet_attribution(
    pkt: &mut PacketRecord,
    process_name: &str,
    process_path: &str,
    remote_host: &str,
    rule_chain: &str,
) {
    if !process_name.is_empty() {
        pkt.process_name = process_name.to_string();
    }
    if !process_path.is_empty() {
        pkt.process_path = process_path.to_string();
    }
    if pkt.remote_host.is_empty() && !remote_host.is_empty() {
        pkt.remote_host = remote_host.to_string();
    }
    if !rule_chain.is_empty() {
        pkt.rule_chain = rule_chain.to_string();
    }

    if let Some(frame_layer) = pkt.layers.first_mut() {
        for (k, v) in &mut frame_layer.fields {
            if k == "归属应用" && !pkt.process_name.is_empty() {
                *v = pkt.process_name.clone();
            } else if k == "进程路径" && !pkt.process_path.is_empty() {
                *v = pkt.process_path.clone();
            }
        }
    }
    if let Some(app_layer) = pkt.layers.last_mut() {
        for (k, v) in &mut app_layer.fields {
            if k == "目标域名 / SNI" && !pkt.remote_host.is_empty() {
                *v = pkt.remote_host.clone();
            } else if k == "命中规则与出站" && !pkt.rule_chain.is_empty() {
                *v = pkt.rule_chain.clone();
            }
        }
    }
}

/// Synthesizes a valid IPv4 + TCP/UDP `PacketRecord` from proxy flow / MITM metadata
/// so the Wireshark 3-pane inspector, Hex view, and `.pcap` export work identically
/// even without root `tcpdump` privilege.
#[allow(clippy::too_many_arguments)]
pub fn build_synthetic_packet(
    source: &str,
    process_name: &str,
    process_path: &str,
    src_ip: &str,
    src_port: u16,
    dst_ip: &str,
    dst_port: u16,
    remote_host: &str,
    l4_proto: &str,
    app_proto: &str,
    rule_chain: &str,
    info: &str,
    payload: &[u8],
    total_len: usize,
) -> PacketRecord {
    let is_udp = l4_proto.eq_ignore_ascii_case("UDP");
    let src_v4 = src_ip
        .parse::<Ipv4Addr>()
        .unwrap_or_else(|_| Ipv4Addr::new(172, 19, 0, 1));
    let dst_v4 = dst_ip
        .parse::<Ipv4Addr>()
        .unwrap_or_else(|_| Ipv4Addr::new(198, 18, 0, 1));
    let cap_payload = &payload[..payload.len().min(1400)];
    let l4_hdr_len = if is_udp { 8 } else { 20 };
    let ip_total_len = (20 + l4_hdr_len + cap_payload.len()) as u16;

    let mut raw = Vec::with_capacity(ip_total_len as usize);
    // IPv4 header (20 bytes)
    raw.push(0x45); // version 4, IHL 5
    raw.push(0x00); // DSCP/ECN
    raw.extend_from_slice(&ip_total_len.to_be_bytes());
    raw.extend_from_slice(&0x1234u16.to_be_bytes()); // Identification
    raw.extend_from_slice(&0x4000u16.to_be_bytes()); // Don't Fragment
    raw.push(64); // TTL
    raw.push(if is_udp { 17 } else { 6 }); // Protocol
    raw.extend_from_slice(&[0x00, 0x00]); // Checksum placeholder
    raw.extend_from_slice(&src_v4.octets());
    raw.extend_from_slice(&dst_v4.octets());
    let csum = ipv4_checksum(&raw[0..20]);
    raw[10..12].copy_from_slice(&csum.to_be_bytes());

    if is_udp {
        let udp_len = (8 + cap_payload.len()) as u16;
        raw.extend_from_slice(&src_port.to_be_bytes());
        raw.extend_from_slice(&dst_port.to_be_bytes());
        raw.extend_from_slice(&udp_len.to_be_bytes());
        raw.extend_from_slice(&[0x00, 0x00]); // UDP checksum optional for IPv4
    } else {
        raw.extend_from_slice(&src_port.to_be_bytes());
        raw.extend_from_slice(&dst_port.to_be_bytes());
        raw.extend_from_slice(&1u32.to_be_bytes()); // Seq
        raw.extend_from_slice(&1u32.to_be_bytes()); // Ack
        raw.push(0x50); // Data offset 5 (20 bytes)
        raw.push(0x18); // PSH, ACK
        raw.extend_from_slice(&65535u16.to_be_bytes()); // Window
        raw.extend_from_slice(&[0x00, 0x00]); // Checksum
        raw.extend_from_slice(&[0x00, 0x00]); // Urgent
    }
    raw.extend_from_slice(cap_payload);

    let effective_len = total_len.max(raw.len());
    let proc_disp = if process_name.is_empty() {
        "System"
    } else {
        process_name
    };
    let is_error = info.contains("403")
        || info.contains("404")
        || info.contains("500")
        || info.contains("502")
        || info.contains("RST");

    let layers = vec![
        DissectedLayer {
            name: "Frame & 应用归属".into(),
            fields: vec![
                ("抓包来源".into(), source.to_string()),
                ("帧长度".into(), format!("{} B", effective_len)),
                ("归属应用".into(), proc_disp.to_string()),
                (
                    "进程路径".into(),
                    if process_path.is_empty() {
                        "-".into()
                    } else {
                        process_path.to_string()
                    },
                ),
            ],
        },
        DissectedLayer {
            name: "Internet Protocol (IPv4)".into(),
            fields: vec![
                ("版本".into(), "IPv4".into()),
                ("源 IP".into(), src_ip.to_string()),
                ("目标 IP".into(), dst_ip.to_string()),
                ("总长度".into(), format!("{} B", ip_total_len)),
                ("TTL".into(), "64".into()),
                (
                    "上层协议".into(),
                    if is_udp { "17 (UDP)".into() } else { "6 (TCP)".into() },
                ),
            ],
        },
        DissectedLayer {
            name: if is_udp {
                "User Datagram Protocol (UDP)".into()
            } else {
                "Transmission Control Protocol (TCP)".into()
            },
            fields: if is_udp {
                vec![
                    ("源端口".into(), src_port.to_string()),
                    ("目标端口".into(), dst_port.to_string()),
                    ("UDP 长度".into(), format!("{} B", 8 + cap_payload.len())),
                    ("负载长度".into(), format!("{} B", cap_payload.len())),
                ]
            } else {
                vec![
                    ("源端口".into(), src_port.to_string()),
                    ("目标端口".into(), dst_port.to_string()),
                    ("标志位 (Flags)".into(), "PSH, ACK".into()),
                    ("负载长度".into(), format!("{} B", cap_payload.len())),
                ]
            },
        },
        DissectedLayer {
            name: "Application & 代理路由".into(),
            fields: vec![
                ("应用层协议".into(), app_proto.to_string()),
                (
                    "目标域名 / SNI".into(),
                    if remote_host.is_empty() {
                        "-".into()
                    } else {
                        remote_host.to_string()
                    },
                ),
                (
                    "命中规则与出站".into(),
                    if rule_chain.is_empty() {
                        "-".into()
                    } else {
                        rule_chain.to_string()
                    },
                ),
                ("摘要".into(), info.to_string()),
            ],
        },
    ];

    PacketRecord {
        id: 0,
        timestamp_ms: Utc::now().timestamp_millis(),
        source: source.to_string(),
        process_name: proc_disp.to_string(),
        process_path: process_path.to_string(),
        src_ip: src_ip.to_string(),
        src_port,
        dst_ip: dst_ip.to_string(),
        dst_port,
        remote_host: remote_host.to_string(),
        l3_proto: "IPv4".into(),
        l4_proto: if is_udp { "UDP".into() } else { "TCP".into() },
        app_proto: app_proto.to_string(),
        tcp_flags: if is_udp { String::new() } else { "PSH, ACK".into() },
        is_error,
        length: effective_len,
        rule_chain: rule_chain.to_string(),
        info: info.to_string(),
        layers,
        raw_ip_bytes: raw,
    }
}

/// Evaluates a Wireshark-style display filter against a packet.
/// Supports `||` / `or`, `&&` / `and`, unary `!` / `not`, `==`, `!=`, `contains`,
/// bare protocol keywords, and plain substring fallback.
pub fn matches_display_filter(pkt: &PacketRecord, expr: &str) -> bool {
    let trimmed = expr.trim();
    if trimmed.is_empty() {
        return true;
    }

    let branches = split_or_branches(trimmed);
    branches.iter().any(|branch| {
        let clauses = split_filter_clauses(branch);
        clauses.iter().all(|clause| eval_single_clause(pkt, clause))
    })
}

fn split_or_branches(expr: &str) -> Vec<String> {
    let mut out = Vec::new();
    for seg in expr.split("||") {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        let mut buf: Vec<&str> = Vec::new();
        for tok in tokens {
            if tok.eq_ignore_ascii_case("or") {
                if !buf.is_empty() {
                    out.push(buf.join(" "));
                    buf.clear();
                }
            } else {
                buf.push(tok);
            }
        }
        if !buf.is_empty() {
            out.push(buf.join(" "));
        }
    }
    if out.is_empty() {
        vec![expr.to_string()]
    } else {
        out
    }
}

fn split_filter_clauses(expr: &str) -> Vec<String> {
    let mut parts = Vec::new();
    for seg in expr.split("&&") {
        let seg = seg.trim();
        if seg.is_empty() {
            continue;
        }
        // Further split on standalone ` and ` (case-insensitive)
        let tokens: Vec<&str> = seg.split_whitespace().collect();
        let mut buf: Vec<&str> = Vec::new();
        let mut i = 0;
        while i < tokens.len() {
            if tokens[i].eq_ignore_ascii_case("and") {
                if !buf.is_empty() {
                    parts.push(buf.join(" "));
                    buf.clear();
                }
                i += 1;
                continue;
            }
            // Group `field op value` triplets cleanly
            if i + 2 < tokens.len()
                && matches!(
                    tokens[i + 1].to_ascii_lowercase().as_str(),
                    "==" | "!=" | "contains"
                )
            {
                if !buf.is_empty() {
                    parts.push(buf.join(" "));
                    buf.clear();
                }
                parts.push(format!("{} {} {}", tokens[i], tokens[i + 1], tokens[i + 2]));
                i += 3;
                continue;
            }
            buf.push(tokens[i]);
            i += 1;
        }
        if !buf.is_empty() {
            // If buf contains bare keywords separated by spaces, treat each as AND clause
            if buf.len() > 1 && !buf.iter().any(|t| matches!(*t, "==" | "!=" | "contains")) {
                for t in buf {
                    parts.push(t.to_string());
                }
            } else {
                parts.push(buf.join(" "));
            }
        }
    }
    parts
}

fn eval_single_clause(pkt: &PacketRecord, clause: &str) -> bool {
    let mut c = clause.trim();
    if c.is_empty() {
        return true;
    }
    let mut negated = false;
    loop {
        if let Some(rest) = c.strip_prefix('!') {
            negated = !negated;
            c = rest.trim();
            continue;
        }
        if c.get(..4).is_some_and(|p| p.eq_ignore_ascii_case("not ")) {
            negated = !negated;
            c = c[4..].trim();
            continue;
        }
        break;
    }
    let res = eval_positive_clause(pkt, c);
    if negated { !res } else { res }
}

fn eval_positive_clause(pkt: &PacketRecord, c: &str) -> bool {
    if c.is_empty() {
        return true;
    }

    // Check explicit operators
    let op_match = if let Some((l, r)) = c.split_once("==") {
        Some((l.trim(), "==", r.trim()))
    } else if let Some((l, r)) = c.split_once("!=") {
        Some((l.trim(), "!=", r.trim()))
    } else {
        let lower = c.to_ascii_lowercase();
        lower.find(" contains ").map(|idx| {
            let l = c[..idx].trim();
            let r = c[idx + " contains ".len()..].trim();
            (l, "contains", r)
        })
    };

    if let Some((field, op, raw_val)) = op_match {
        let val = raw_val.trim_matches(['"', '\'']).to_ascii_lowercase();
        let f = field.to_ascii_lowercase();

        let matches = match f.as_str() {
            "app" | "process" | "proc" => {
                let target = format!(
                    "{} {}",
                    pkt.process_name.to_ascii_lowercase(),
                    pkt.process_path.to_ascii_lowercase()
                );
                if op == "contains" {
                    target.contains(&val)
                } else {
                    pkt.process_name.to_ascii_lowercase() == val || target.contains(&val)
                }
            }
            "ip" => {
                let s = pkt.src_ip.to_ascii_lowercase();
                let d = pkt.dst_ip.to_ascii_lowercase();
                if op == "contains" {
                    s.contains(&val) || d.contains(&val)
                } else {
                    s == val || d == val
                }
            }
            "src" | "ip.src" => {
                let s = format!("{}:{}", pkt.src_ip, pkt.src_port).to_ascii_lowercase();
                if op == "contains" {
                    s.contains(&val)
                } else {
                    pkt.src_ip.to_ascii_lowercase() == val || s == val
                }
            }
            "dst" | "ip.dst" => {
                let d = format!("{}:{}", pkt.dst_ip, pkt.dst_port).to_ascii_lowercase();
                let h = pkt.remote_host.to_ascii_lowercase();
                if op == "contains" {
                    d.contains(&val) || h.contains(&val)
                } else {
                    pkt.dst_ip.to_ascii_lowercase() == val || d == val || h == val
                }
            }
            "host" | "domain" | "sni" => {
                let h = pkt.remote_host.to_ascii_lowercase();
                if op == "contains" {
                    h.contains(&val) || pkt.dst_ip.to_ascii_lowercase().contains(&val)
                } else {
                    h == val
                }
            }
            "port" => {
                let sp = pkt.src_port.to_string();
                let dp = pkt.dst_port.to_string();
                sp == val || dp == val
            }
            "proto" | "protocol" => {
                let l4 = pkt.l4_proto.to_ascii_lowercase();
                let ap = pkt.app_proto.to_ascii_lowercase();
                if op == "contains" {
                    l4.contains(&val) || ap.contains(&val)
                } else {
                    l4 == val || ap == val
                }
            }
            "rule" | "outbound" | "chain" => {
                pkt.rule_chain.to_ascii_lowercase().contains(&val)
            }
            "info" => pkt.info.to_ascii_lowercase().contains(&val),
            _ => {
                let hay = packet_haystack(pkt);
                hay.contains(&c.to_ascii_lowercase())
            }
        };

        return if op == "!=" { !matches } else { matches };
    }

    // Bare protocol / keyword filters
    let kw = c.to_ascii_lowercase();
    let l4 = pkt.l4_proto.to_ascii_lowercase();
    let ap = pkt.app_proto.to_ascii_lowercase();
    match kw.as_str() {
        "tcp" => l4 == "tcp" || ap == "tcp",
        "udp" => l4 == "udp" || ap == "udp",
        "dns" => ap == "dns" || pkt.dst_port == 53 || pkt.src_port == 53,
        "tls" | "ssl" => ap == "tls" || ap == "https",
        "https" => ap == "https" || ap == "tls" || pkt.dst_port == 443,
        "http" => ap == "http" || ap == "https",
        "quic" | "h3" => ap == "quic",
        "ws" | "websocket" => ap == "ws",
        "ssh" => ap == "ssh" || pkt.dst_port == 22,
        "icmp" | "icmpv6" => l4.starts_with("icmp"),
        "error" | "rst" | "err" => pkt.is_error,
        _ => packet_haystack(pkt).contains(&kw),
    }
}

fn packet_haystack(pkt: &PacketRecord) -> String {
    format!(
        "{} {} {} {}:{} {}:{} {} {} {} {} {}",
        pkt.process_name,
        pkt.process_path,
        pkt.remote_host,
        pkt.src_ip,
        pkt.src_port,
        pkt.dst_ip,
        pkt.dst_port,
        pkt.l4_proto,
        pkt.app_proto,
        pkt.tcp_flags,
        pkt.rule_chain,
        pkt.info
    )
    .to_ascii_lowercase()
}

fn strip_link_header(raw: &[u8], link_type: u32) -> Option<&[u8]> {
    match link_type {
        LINKTYPE_RAW | LINKTYPE_RAW_ALT => Some(raw),
        LINKTYPE_NULL => {
            if raw.len() < 4 {
                return None;
            }
            let af_le = u32::from_le_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let af_be = u32::from_be_bytes([raw[0], raw[1], raw[2], raw[3]]);
            let is_ip = matches!(af_le, 2 | 10 | 24 | 28 | 30) || matches!(af_be, 2 | 10 | 24 | 28 | 30);
            if is_ip {
                Some(&raw[4..])
            } else {
                None
            }
        }
        LINKTYPE_ETHERNET => {
            if raw.len() < 14 {
                return None;
            }
            let mut offset = 14;
            let mut ethertype = u16::from_be_bytes([raw[12], raw[13]]);
            if ethertype == 0x8100 && raw.len() >= 18 {
                ethertype = u16::from_be_bytes([raw[16], raw[17]]);
                offset = 18;
            }
            if matches!(ethertype, 0x0800 | 0x86dd) {
                Some(&raw[offset..])
            } else {
                None
            }
        }
        _ => {
            if raw.first().map(|b| (*b >> 4) == 4 || (*b >> 4) == 6).unwrap_or(false) {
                Some(raw)
            } else if raw.len() > 4 {
                Some(&raw[4..])
            } else {
                None
            }
        }
    }
}

fn ip_proto_name(proto: u8) -> &'static str {
    match proto {
        1 => "ICMP",
        6 => "TCP",
        17 => "UDP",
        58 => "ICMPv6",
        _ => "IP",
    }
}

fn format_tcp_flags(b: u8) -> String {
    let mut flags = Vec::new();
    if b & 0x01 != 0 {
        flags.push("FIN");
    }
    if b & 0x02 != 0 {
        flags.push("SYN");
    }
    if b & 0x04 != 0 {
        flags.push("RST");
    }
    if b & 0x08 != 0 {
        flags.push("PSH");
    }
    if b & 0x10 != 0 {
        flags.push("ACK");
    }
    if b & 0x20 != 0 {
        flags.push("URG");
    }
    flags.join(", ")
}

fn ipv4_checksum(header: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut i = 0;
    while i + 1 < header.len() {
        sum += u16::from_be_bytes([header[i], header[i + 1]]) as u32;
        i += 2;
    }
    while (sum >> 16) != 0 {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !(sum as u16)
}

fn extract_tls_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[1] != 0x03 || buf[5] != 0x01 {
        return None;
    }
    let rec_len = u16::from_be_bytes([buf[3], buf[4]]) as usize;
    let end = (5 + rec_len).min(buf.len());
    let mut pos = 5 + 4 + 2 + 32; // handshake hdr(4) + version(2) + random(32)
    if pos >= end {
        return None;
    }
    let sid_len = buf[pos] as usize;
    pos += 1 + sid_len;
    if pos + 2 > end {
        return None;
    }
    let cs_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cs_len;
    if pos >= end {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > end {
        return None;
    }
    let ext_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_len).min(end);
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let list_end = pos + 2 + u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
            let mut s = pos + 2;
            while s + 3 <= list_end.min(pos + elen) {
                let ntype = buf[s];
                let nlen = u16::from_be_bytes([buf[s + 1], buf[s + 2]]) as usize;
                s += 3;
                if s + nlen <= end && ntype == 0 {
                    return String::from_utf8(buf[s..s + nlen].to_vec()).ok();
                }
                s += nlen;
            }
        }
        pos += elen;
    }
    None
}

fn parse_dns_qname(msg: &[u8], start: usize) -> Option<String> {
    let mut pos = start;
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut hops = 0;
    while pos < msg.len() && hops < 32 {
        hops += 1;
        let len = msg[pos];
        if len == 0 {
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if pos + 1 >= msg.len() {
                break;
            }
            let ptr = (((len & 0x3f) as usize) << 8) | (msg[pos + 1] as usize);
            if ptr >= msg.len() {
                break;
            }
            pos = ptr;
            jumped = true;
            continue;
        }
        let llen = len as usize;
        pos += 1;
        if pos + llen > msg.len() {
            break;
        }
        labels.push(String::from_utf8_lossy(&msg[pos..pos + llen]).to_string());
        pos += llen;
        if jumped && labels.len() > 20 {
            break;
        }
    }
    if labels.is_empty() {
        None
    } else {
        Some(labels.join("."))
    }
}

fn extract_http_summary(payload: &[u8]) -> Option<(String, Option<String>)> {
    let prefixes: &[&[u8]] = &[
        b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"OPTIONS ", b"PATCH ", b"HTTP/1.",
    ];
    if !prefixes.iter().any(|p| payload.starts_with(p)) {
        return None;
    }
    let text = String::from_utf8_lossy(&payload[..payload.len().min(512)]);
    let mut lines = text.lines();
    let first = lines.next()?.trim().to_string();
    let mut host = None;
    for l in lines {
        if let Some(rest) = l.strip_prefix("Host:").or_else(|| l.strip_prefix("host:")) {
            host = Some(rest.trim().to_string());
            break;
        }
    }
    Some((first, host))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_tls_client_hello(sni: &str) -> Vec<u8> {
        let host_bytes = sni.as_bytes();
        let mut sni_ext = Vec::new();
        let entry_len = 1 + 2 + host_bytes.len();
        sni_ext.extend_from_slice(&(entry_len as u16).to_be_bytes());
        sni_ext.push(0x00); // host_name
        sni_ext.extend_from_slice(&(host_bytes.len() as u16).to_be_bytes());
        sni_ext.extend_from_slice(host_bytes);

        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext.len() as u16).to_be_bytes());
        exts.extend_from_slice(&sni_ext);

        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
        body.extend_from_slice(&[0x11; 32]); // Random
        body.push(0x00); // session id len
        body.extend_from_slice(&2u16.to_be_bytes()); // cipher suites len
        body.extend_from_slice(&[0x13, 0x01]);
        body.push(0x01); // compression len
        body.push(0x00);
        body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        body.extend_from_slice(&exts);

        let mut hs = Vec::new();
        hs.push(0x01); // ClientHello
        let b_len = body.len();
        hs.push(((b_len >> 16) & 0xff) as u8);
        hs.push(((b_len >> 8) & 0xff) as u8);
        hs.push((b_len & 0xff) as u8);
        hs.extend_from_slice(&body);

        let mut rec = Vec::new();
        rec.extend_from_slice(&[0x16, 0x03, 0x01]);
        rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
        rec.extend_from_slice(&hs);
        rec
    }

    #[test]
    fn dissects_bsd_utun_ipv4_tcp_tls_sni() {
        let tls = build_tls_client_hello("api.openai.com");
        let pkt = build_synthetic_packet(
            "TUN (utun)",
            "Google Chrome",
            "/Applications/Google Chrome.app",
            "172.19.0.1",
            54321,
            "104.18.7.192",
            443,
            "",
            "TCP",
            "TCP",
            "Proxy → JP",
            "raw",
            &tls,
            tls.len() + 40,
        );
        // Prepend BSD LINKTYPE_NULL AF_INET (2) 4-byte header
        let mut with_bsd = Vec::with_capacity(4 + pkt.raw_ip_bytes.len());
        with_bsd.extend_from_slice(&2u32.to_le_bytes());
        with_bsd.extend_from_slice(&pkt.raw_ip_bytes);

        let parsed = dissect_raw_packet(&with_bsd, LINKTYPE_NULL).expect("must dissect");
        assert_eq!(parsed.l3_proto, "IPv4");
        assert_eq!(parsed.l4_proto, "TCP");
        assert_eq!(parsed.app_proto, "TLS");
        assert_eq!(parsed.src_ip, "172.19.0.1");
        assert_eq!(parsed.src_port, 54321);
        assert_eq!(parsed.dst_ip, "104.18.7.192");
        assert_eq!(parsed.dst_port, 443);
        assert_eq!(parsed.remote_host, "api.openai.com");
        assert!(parsed.info.contains("SNI=api.openai.com"));
        assert_eq!(parsed.layers.len(), 4);
    }

    #[test]
    fn dissects_ipv4_udp_dns_query() {
        let mut dns = vec![
            0xab, 0xcd, // txid
            0x01, 0x00, // standard query
            0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ];
        dns.push(6);
        dns.extend_from_slice(b"github");
        dns.push(3);
        dns.extend_from_slice(b"com");
        dns.push(0);
        dns.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]);

        let syn = build_synthetic_packet(
            "TUN (utun)",
            "mDNSResponder",
            "",
            "172.19.0.1",
            51234,
            "1.1.1.1",
            53,
            "",
            "UDP",
            "UDP",
            "",
            "",
            &dns,
            dns.len() + 28,
        );
        let parsed = dissect_raw_packet(&syn.raw_ip_bytes, LINKTYPE_RAW).expect("must dissect dns");
        assert_eq!(parsed.l4_proto, "UDP");
        assert_eq!(parsed.app_proto, "DNS");
        assert_eq!(parsed.remote_host, "github.com");
        assert!(parsed.info.contains("Standard query"));
        assert!(parsed.info.contains("github.com"));
    }

    #[test]
    fn matches_wireshark_display_filters() {
        let pkt = build_synthetic_packet(
            "TUN (utun)",
            "Google Chrome",
            "/Applications/Google Chrome.app",
            "172.19.0.1",
            54321,
            "104.18.7.192",
            443,
            "api.openai.com",
            "TCP",
            "TLS",
            "DOMAIN-SUFFIX → Proxy → JP-HY2",
            "Client Hello SNI=api.openai.com",
            b"hello",
            128,
        );
        assert!(matches_display_filter(&pkt, ""));
        assert!(matches_display_filter(&pkt, "tls"));
        assert!(matches_display_filter(&pkt, "tcp"));
        assert!(!matches_display_filter(&pkt, "udp"));
        assert!(matches_display_filter(&pkt, "app == Chrome && port == 443"));
        assert!(matches_display_filter(&pkt, "host contains openai"));
        assert!(matches_display_filter(&pkt, "ip != 1.1.1.1"));
        assert!(!matches_display_filter(&pkt, "ip == 1.1.1.1"));
        assert!(!matches_display_filter(&pkt, "udp && dns"));
        assert!(matches_display_filter(&pkt, "JP-HY2"));
        assert!(matches_display_filter(&pkt, "dns || tls"));
        assert!(matches_display_filter(&pkt, "dns or tls"));
        assert!(!matches_display_filter(&pkt, "dns || quic"));
        assert!(matches_display_filter(&pkt, "!dns && tcp"));
        assert!(!matches_display_filter(&pkt, "!tls"));
        assert!(matches_display_filter(&pkt, "!error"));
        assert!(matches_display_filter(&pkt, "not udp and port == 443"));
    }

    #[test]
    fn exports_valid_wireshark_pcap_file() {
        let mut store = PacketStore::new(100);
        let p1 = build_synthetic_packet(
            "Proxy Flow",
            "WeChat",
            "",
            "172.19.0.1",
            50001,
            "119.147.20.1",
            443,
            "weixin.qq.com",
            "TCP",
            "TLS",
            "DIRECT",
            "WeChat TLS",
            b"\x16\x03\x01\x00\x05hello",
            64,
        );
        let p1_len = p1.raw_ip_bytes.len();
        store.push(p1);

        let pcap = store.export_pcap();
        assert!(pcap.len() == 24 + 16 + p1_len);
        assert_eq!(u32::from_le_bytes(pcap[0..4].try_into().unwrap()), 0xa1b2c3d4);
        assert_eq!(u16::from_le_bytes(pcap[4..6].try_into().unwrap()), 2);
        assert_eq!(u16::from_le_bytes(pcap[6..8].try_into().unwrap()), 4);
        assert_eq!(u32::from_le_bytes(pcap[20..24].try_into().unwrap()), LINKTYPE_RAW);
        assert_eq!(u32::from_le_bytes(pcap[32..36].try_into().unwrap()), p1_len as u32);
    }

    #[test]
    fn cjk_and_emoji_display_filter_never_panics() {
        let pkt = build_synthetic_packet(
            "TUN",
            "微信",
            "",
            "172.19.0.1",
            51234,
            "119.147.20.1",
            443,
            "weixin.qq.com",
            "TCP",
            "TLS",
            "DIRECT",
            "微信测试消息",
            b"hello",
            32,
        );
        // Previously panicked at byte slice c[..4] on multi-byte UTF-8 input > 4 bytes.
        assert!(matches_display_filter(&pkt, "微信"));
        assert!(!matches_display_filter(&pkt, "香港过滤"));
        assert!(!matches_display_filter(&pkt, "not 微信"));
        assert!(matches_display_filter(&pkt, "🚀🔥").eq(&false));
    }
}
