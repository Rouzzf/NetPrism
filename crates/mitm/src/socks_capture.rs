use crate::logs::{LogHub, LogLevel};
use crate::store::{CaptureProtocol, CaptureStore};
use crate::tcp_capture::{format_bytes_preview, relay_and_capture_tcp};
use crate::ws::{WsDirection, WsFrame};
use anyhow::{Result, bail};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};

/// Handles an incoming RFC 1928 SOCKS5 connection on the unified capture port,
/// supporting BOTH `CMD=0x01` (raw TCP stream capture) and `CMD=0x03` (UDP datagram capture).
pub async fn handle_socks5_connection(
    mut client: TcpStream,
    store: Arc<RwLock<CaptureStore>>,
    log_hub: Option<Arc<LogHub>>,
    process_name: Option<String>,
) -> Result<()> {
    // 1. Greeting: VER(1) NMETHODS(1) METHODS(N)
    let mut head = [0u8; 2];
    client.read_exact(&mut head).await?;
    if head[0] != 0x05 {
        bail!("not SOCKS5");
    }
    let mut methods = vec![0u8; head[1] as usize];
    client.read_exact(&mut methods).await?;
    // Accept NO AUTHENTICATION (0x00).
    client.write_all(&[0x05, 0x00]).await?;

    // 2. Request: VER CMD RSV ATYP DST.ADDR DST.PORT
    let mut req_head = [0u8; 4];
    client.read_exact(&mut req_head).await?;
    if req_head[0] != 0x05 {
        bail!("invalid SOCKS5 request version");
    }
    let cmd = req_head[1];
    let (dst_host, dst_port) = read_socks5_addr(&mut client, req_head[3]).await?;

    match cmd {
        0x01 => {
            // TCP CONNECT with full bidirectional packet capture.
            let upstream = match TcpStream::connect((dst_host.as_str(), dst_port)).await {
                Ok(s) => s,
                Err(e) => {
                    let _ = client
                        .write_all(&[0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                        .await;
                    return Err(e.into());
                }
            };
            client
                .write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0])
                .await?;
            if let Some(h) = &log_hub {
                h.push(
                    "MITM",
                    LogLevel::Debug,
                    format!("SOCKS5 TCP 抓包: {}:{}", dst_host, dst_port),
                );
            }
            relay_and_capture_tcp(
                client,
                upstream,
                dst_host,
                dst_port,
                store,
                process_name,
                Some("SOCKS5 TCP".into()),
                b"",
            )
            .await;
            Ok(())
        }
        0x03 => {
            // UDP ASSOCIATE with full bidirectional datagram capture.
            let relay_sock = UdpSocket::bind("127.0.0.1:0").await?;
            let relay_addr = relay_sock.local_addr()?;
            let mut reply = vec![0x05, 0x00, 0x00, 0x01];
            match relay_addr.ip() {
                IpAddr::V4(v4) => reply.extend_from_slice(&v4.octets()),
                IpAddr::V6(_) => reply.extend_from_slice(&[127, 0, 0, 1]),
            }
            reply.extend_from_slice(&relay_addr.port().to_be_bytes());
            client.write_all(&reply).await?;

            if let Some(h) = &log_hub {
                h.push(
                    "MITM",
                    LogLevel::Info,
                    format!("SOCKS5 UDP 抓包中继启动于 {}", relay_addr),
                );
            }

            run_udp_relay(client, relay_sock, store, process_name).await;
            Ok(())
        }
        _ => {
            let _ = client
                .write_all(&[0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
                .await;
            bail!("unsupported SOCKS5 cmd {}", cmd);
        }
    }
}

async fn run_udp_relay(
    mut ctrl_tcp: TcpStream,
    relay_sock: UdpSocket,
    store: Arc<RwLock<CaptureStore>>,
    process_name: Option<String>,
) {
    let started = Instant::now();
    let outbound_sock = match UdpSocket::bind("0.0.0.0:0").await {
        Ok(s) => s,
        Err(_) => return,
    };

    let mut client_udp_addr: Option<SocketAddr> = None;
    let mut exchange_id: Option<u64> = None;
    let mut c2s_total = 0usize;
    let mut s2c_total = 0usize;
    let mut seq = 1u64;

    let mut in_buf = [0u8; 65535];
    let mut out_buf = [0u8; 65535];
    let mut ctrl_buf = [0u8; 16];

    loop {
        tokio::select! {
            // Stop UDP relay when TCP control socket closes.
            res = ctrl_tcp.read(&mut ctrl_buf) => {
                match res {
                    Ok(0) | Err(_) => break,
                    Ok(_) => {}
                }
            }
            // Client -> Target UDP datagram (RFC 1928 UDP encapsulation).
            res = relay_sock.recv_from(&mut in_buf) => {
                let Ok((n, src)) = res else { break; };
                let Some((dst_host, dst_port, payload)) = parse_udp_packet(&in_buf[..n]) else {
                    continue;
                };
                client_udp_addr = Some(src);
                c2s_total += payload.len();

                let ex_id = match exchange_id {
                    Some(id) => id,
                    None => {
                        let id = if let Ok(mut st) = store.write() {
                            let item = st.record_with_process(
                                "UDP".into(),
                                "udp".into(),
                                dst_host.clone(),
                                format!(":{}", dst_port),
                                0,
                                vec![("transport".into(), "SOCKS5-UDP".into())],
                                vec![],
                                payload,
                                b"",
                                0,
                                false,
                                Some("SOCKS5 UDP".into()),
                                process_name.clone(),
                            );
                            st.set_protocol_and_port(item.id, CaptureProtocol::Udp, dst_port);
                            item.id
                        } else {
                            0
                        };
                        exchange_id = Some(id);
                        id
                    }
                };

                if let Ok(mut st) = store.write() {
                    st.append_ws_frame(
                        ex_id,
                        WsFrame {
                            id: seq,
                            timestamp_ms: chrono::Utc::now().timestamp_millis(),
                            direction: WsDirection::ClientToServer,
                            opcode: "UDP".into(),
                            payload_preview: format_bytes_preview(payload, 512),
                            size_bytes: payload.len(),
                        },
                    );
                    seq += 1;
                    st.update_transfer_stats(
                        ex_id,
                        c2s_total,
                        s2c_total,
                        started.elapsed().as_millis() as u64,
                        None,
                    );
                }

                let _ = outbound_sock
                    .send_to(payload, (dst_host.as_str(), dst_port))
                    .await;
            }
            // Target -> Client UDP reply.
            res = outbound_sock.recv_from(&mut out_buf) => {
                let Ok((n, remote)) = res else { continue; };
                let Some(cli) = client_udp_addr else { continue; };
                let payload = &out_buf[..n];
                s2c_total += n;

                if let Some(ex_id) = exchange_id {
                    if let Ok(mut st) = store.write() {
                        st.append_ws_frame(
                            ex_id,
                            WsFrame {
                                id: seq,
                                timestamp_ms: chrono::Utc::now().timestamp_millis(),
                                direction: WsDirection::ServerToClient,
                                opcode: "UDP".into(),
                                payload_preview: format_bytes_preview(payload, 512),
                                size_bytes: n,
                            },
                        );
                        seq += 1;
                        st.update_transfer_stats(
                            ex_id,
                            c2s_total,
                            s2c_total,
                            started.elapsed().as_millis() as u64,
                            None,
                        );
                    }
                }

                let wrapped = build_udp_packet(remote, payload);
                let _ = relay_sock.send_to(&wrapped, cli).await;
            }
        }
    }
}

async fn read_socks5_addr(stream: &mut TcpStream, atyp: u8) -> Result<(String, u16)> {
    let host = match atyp {
        0x01 => {
            let mut b = [0u8; 4];
            stream.read_exact(&mut b).await?;
            Ipv4Addr::from(b).to_string()
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).await?;
            let mut b = vec![0u8; len[0] as usize];
            stream.read_exact(&mut b).await?;
            String::from_utf8_lossy(&b).to_string()
        }
        0x04 => {
            let mut b = [0u8; 16];
            stream.read_exact(&mut b).await?;
            Ipv6Addr::from(b).to_string()
        }
        _ => bail!("invalid SOCKS5 ATYP {}", atyp),
    };
    let mut pb = [0u8; 2];
    stream.read_exact(&mut pb).await?;
    Ok((host, u16::from_be_bytes(pb)))
}

fn parse_udp_packet(buf: &[u8]) -> Option<(String, u16, &[u8])> {
    if buf.len() < 10 || buf[2] != 0x00 {
        return None;
    }
    let atyp = buf[3];
    let (host, offset) = match atyp {
        0x01 => {
            if buf.len() < 10 {
                return None;
            }
            let ip = Ipv4Addr::new(buf[4], buf[5], buf[6], buf[7]).to_string();
            (ip, 8)
        }
        0x03 => {
            let dlen = buf[4] as usize;
            if buf.len() < 5 + dlen + 2 {
                return None;
            }
            let h = String::from_utf8_lossy(&buf[5..5 + dlen]).to_string();
            (h, 5 + dlen)
        }
        0x04 => {
            if buf.len() < 22 {
                return None;
            }
            let mut arr = [0u8; 16];
            arr.copy_from_slice(&buf[4..20]);
            (Ipv6Addr::from(arr).to_string(), 20)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([buf[offset], buf[offset + 1]]);
    Some((host, port, &buf[offset + 2..]))
}

pub fn build_udp_packet(addr: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 24);
    out.extend_from_slice(&[0x00, 0x00, 0x00]); // RSV(2) FRAG(1)
    match addr.ip() {
        IpAddr::V4(v4) => {
            out.push(0x01);
            out.extend_from_slice(&v4.octets());
        }
        IpAddr::V6(v6) => {
            out.push(0x04);
            out.extend_from_slice(&v6.octets());
        }
    }
    out.extend_from_slice(&addr.port().to_be_bytes());
    out.extend_from_slice(payload);
    out
}
