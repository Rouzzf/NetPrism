use crate::logs::{LogHub, LogLevel};
use crate::store::{CaptureProtocol, CaptureStore};
use crate::ws::{WsDirection, WsFrame};
use anyhow::Result;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};
use tokio::net::UdpSocket;
use tokio::sync::oneshot;

pub struct DnsCaptureHandle {
    addr: SocketAddr,
    shutdown_tx: Option<oneshot::Sender<()>>,
    task: tokio::task::JoinHandle<()>,
}

impl DnsCaptureHandle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stop(mut self) {
        if let Some(tx) = self.shutdown_tx.take() {
            let _ = tx.send(());
        }
        self.task.abort();
    }
}

/// Starts a UDP DNS packet capture forwarder (RFC 1035) that records every query/answer
/// into `CaptureStore` as `CaptureProtocol::Dns`.
pub async fn start_dns_capture_server(
    bind_addr: SocketAddr,
    upstream_dns: SocketAddr,
    store: Arc<RwLock<CaptureStore>>,
    log_hub: Option<Arc<LogHub>>,
) -> Result<DnsCaptureHandle> {
    let sock = Arc::new(UdpSocket::bind(bind_addr).await?);
    let addr = sock.local_addr()?;
    if let Some(h) = &log_hub {
        h.push(
            "MITM",
            LogLevel::Info,
            format!("DNS 抓包转发监听于 {} → {}", addr, upstream_dns),
        );
    }

    let (shutdown_tx, mut shutdown_rx) = oneshot::channel::<()>();
    let sock_loop = Arc::clone(&sock);
    let task = tokio::spawn(async move {
        let mut buf = [0u8; 4096];
        loop {
            tokio::select! {
                _ = &mut shutdown_rx => break,
                res = sock_loop.recv_from(&mut buf) => {
                    let Ok((n, peer)) = res else { continue; };
                    let query = buf[..n].to_vec();
                    let sock_r = Arc::clone(&sock_loop);
                    let st = Arc::clone(&store);
                    tokio::spawn(async move {
                        let started = Instant::now();
                        let (qname, qtype) = parse_dns_question(&query)
                            .unwrap_or_else(|| ("unknown".into(), "QUERY".into()));

                        let Ok(up) = UdpSocket::bind("0.0.0.0:0").await else { return; };
                        let _ = up.send_to(&query, upstream_dns).await;
                        let mut rbuf = [0u8; 4096];
                        let (rcode, answers, rlen) = match tokio::time::timeout(
                            Duration::from_secs(3),
                            up.recv_from(&mut rbuf),
                        )
                        .await
                        {
                            Ok(Ok((rn, _))) => {
                                let resp = &rbuf[..rn];
                                let _ = sock_r.send_to(resp, peer).await;
                                let (rc, ans) = parse_dns_answers(resp);
                                (rc, ans, rn)
                            }
                            _ => (2u16, vec!["TIMEOUT".into()], 0usize),
                        };

                        let ans_summary = if answers.is_empty() {
                            format!("RCODE={}", rcode)
                        } else {
                            answers.join(", ")
                        };
                        let dur = started.elapsed().as_millis() as u64;
                        if let Ok(mut guard) = st.write() {
                            let item = guard.record_with_process(
                                qtype.clone(),
                                "dns".into(),
                                qname.clone(),
                                ans_summary.clone(),
                                rcode,
                                vec![("client".into(), peer.to_string())],
                                vec![("upstream".into(), upstream_dns.to_string())],
                                &query,
                                &rbuf[..rlen],
                                dur,
                                false,
                                Some("DNS Capture".into()),
                                None,
                            );
                            guard.set_protocol_and_port(
                                item.id,
                                CaptureProtocol::Dns,
                                upstream_dns.port(),
                            );
                            guard.append_ws_frame(
                                item.id,
                                WsFrame {
                                    id: 1,
                                    timestamp_ms: chrono::Utc::now().timestamp_millis(),
                                    direction: WsDirection::ClientToServer,
                                    opcode: qtype,
                                    payload_preview: format!("QUERY {}", qname),
                                    size_bytes: query.len(),
                                },
                            );
                            guard.append_ws_frame(
                                item.id,
                                WsFrame {
                                    id: 2,
                                    timestamp_ms: chrono::Utc::now().timestamp_millis(),
                                    direction: WsDirection::ServerToClient,
                                    opcode: format!("RCODE {}", rcode),
                                    payload_preview: ans_summary,
                                    size_bytes: rlen,
                                },
                            );
                        }
                    });
                }
            }
        }
    });

    Ok(DnsCaptureHandle {
        addr,
        shutdown_tx: Some(shutdown_tx),
        task,
    })
}

/// Decodes a DNS Question `(qname, qtype_label)` from a raw RFC 1035 packet.
pub fn parse_dns_question(pkt: &[u8]) -> Option<(String, String)> {
    if pkt.len() < 12 {
        return None;
    }
    let (name, off) = read_dns_name(pkt, 12)?;
    if off + 4 > pkt.len() {
        return None;
    }
    let qtype = u16::from_be_bytes([pkt[off], pkt[off + 1]]);
    let label = match qtype {
        1 => "A",
        28 => "AAAA",
        5 => "CNAME",
        65 => "HTTPS",
        16 => "TXT",
        15 => "MX",
        33 => "SRV",
        12 => "PTR",
        _ => "OTHER",
    }
    .to_string();
    Some((name, label))
}

/// Decodes RCODE and human-readable Answer strings (`A`, `AAAA`, `CNAME`) from a DNS response.
pub fn parse_dns_answers(pkt: &[u8]) -> (u16, Vec<String>) {
    if pkt.len() < 12 {
        return (1, Vec::new());
    }
    let rcode = (pkt[3] & 0x0f) as u16;
    let qdcount = u16::from_be_bytes([pkt[4], pkt[5]]) as usize;
    let ancount = u16::from_be_bytes([pkt[6], pkt[7]]) as usize;
    let mut off = 12;

    for _ in 0..qdcount {
        let Some((_, next)) = read_dns_name(pkt, off) else {
            return (rcode, Vec::new());
        };
        off = next + 4;
    }

    let mut answers = Vec::new();
    for _ in 0..ancount {
        let Some((_, next)) = read_dns_name(pkt, off) else {
            break;
        };
        if next + 10 > pkt.len() {
            break;
        }
        let rtype = u16::from_be_bytes([pkt[next], pkt[next + 1]]);
        let rdlen = u16::from_be_bytes([pkt[next + 8], pkt[next + 9]]) as usize;
        let rdata_start = next + 10;
        let rdata_end = rdata_start + rdlen;
        if rdata_end > pkt.len() {
            break;
        }
        match rtype {
            1 if rdlen == 4 => {
                answers.push(
                    Ipv4Addr::new(
                        pkt[rdata_start],
                        pkt[rdata_start + 1],
                        pkt[rdata_start + 2],
                        pkt[rdata_start + 3],
                    )
                    .to_string(),
                );
            }
            28 if rdlen == 16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(&pkt[rdata_start..rdata_end]);
                answers.push(Ipv6Addr::from(b).to_string());
            }
            5 => {
                if let Some((cname, _)) = read_dns_name(pkt, rdata_start) {
                    answers.push(format!("CNAME {}", cname));
                }
            }
            _ => {}
        }
        off = rdata_end;
    }
    (rcode, answers)
}

fn read_dns_name(pkt: &[u8], mut off: usize) -> Option<(String, usize)> {
    let mut labels = Vec::new();
    let mut jumped = false;
    let mut return_off = off;

    for _ in 0..64 {
        if off >= pkt.len() {
            return None;
        }
        let len = pkt[off];
        if len == 0 {
            if !jumped {
                return_off = off + 1;
            }
            break;
        }
        if (len & 0xc0) == 0xc0 {
            if off + 1 >= pkt.len() {
                return None;
            }
            if !jumped {
                return_off = off + 2;
                jumped = true;
            }
            off = (((len & 0x3f) as usize) << 8) | (pkt[off + 1] as usize);
            continue;
        }
        off += 1;
        let end = off + len as usize;
        if end > pkt.len() {
            return None;
        }
        labels.push(String::from_utf8_lossy(&pkt[off..end]).to_string());
        off = end;
    }
    Some((labels.join("."), return_off))
}

/// Builds a minimal RFC 1035 DNS A query (used in tests).
pub fn build_dns_a_query(id: u16, domain: &str) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(64);
    pkt.extend_from_slice(&id.to_be_bytes());
    pkt.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in domain.split('.') {
        pkt.push(label.len() as u8);
        pkt.extend_from_slice(label.as_bytes());
    }
    pkt.push(0x00);
    pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // QTYPE=A, QCLASS=IN
    pkt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dns_query_and_ipv4_answer() {
        let mut pkt = build_dns_a_query(0x1234, "example.com");
        pkt[2] = 0x81;
        pkt[3] = 0x80; // response, NOERROR
        pkt[7] = 0x01; // ANCOUNT=1
        pkt.extend_from_slice(&[0xc0, 0x0c]); // pointer to question name
        pkt.extend_from_slice(&[0x00, 0x01, 0x00, 0x01]); // A, IN
        pkt.extend_from_slice(&60u32.to_be_bytes()); // TTL
        pkt.extend_from_slice(&4u16.to_be_bytes()); // RDLENGTH
        pkt.extend_from_slice(&[93, 184, 216, 34]);

        let (qname, qtype) = parse_dns_question(&pkt).unwrap();
        assert_eq!(qname, "example.com");
        assert_eq!(qtype, "A");
        let (rcode, answers) = parse_dns_answers(&pkt);
        assert_eq!(rcode, 0);
        assert_eq!(answers, vec!["93.184.216.34"]);
    }
}
