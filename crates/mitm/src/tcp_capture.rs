use crate::store::{CaptureProtocol, CaptureStore};
use crate::ws::{WsDirection, WsFrame};
use std::sync::{Arc, RwLock};
use std::time::Instant;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};

/// Sniffs common L4/L7 application protocols on the first client TCP payload
/// (including zero-decryption TLS ClientHello SNI extraction!).
pub fn sniff_tcp_protocol(bytes: &[u8]) -> (String, Option<String>) {
    if bytes.is_empty() {
        return ("TCP".into(), None);
    }
    if bytes.starts_with(b"SSH-") {
        return ("SSH".into(), None);
    }
    if let Some(sni) = parse_tls_client_hello_sni(bytes) {
        return ("TLS".into(), Some(sni));
    }
    if bytes.len() >= 5 && bytes[0] == 0x16 && bytes[1] == 0x03 {
        return ("TLS".into(), None);
    }
    if bytes.starts_with(b"GET ")
        || bytes.starts_with(b"POST ")
        || bytes.starts_with(b"PUT ")
        || bytes.starts_with(b"HEAD ")
        || bytes.starts_with(b"HTTP/")
    {
        return ("HTTP".into(), None);
    }
    if matches!(bytes[0], b'*' | b'+' | b'$') && bytes.windows(2).any(|w| w == b"\r\n") {
        return ("RESP".into(), None);
    }
    ("TCP".into(), None)
}

/// Parses TLS ClientHello SNI (`extension_type == 0x0000`) from a raw TCP record.
pub fn parse_tls_client_hello_sni(buf: &[u8]) -> Option<String> {
    if buf.len() < 43 || buf[0] != 0x16 || buf[5] != 0x01 {
        return None;
    }
    let mut pos = 5 + 4 + 2 + 32; // record(5) + hs_header(4) + version(2) + random(32)
    if pos >= buf.len() {
        return None;
    }
    let sess_len = buf[pos] as usize;
    pos += 1 + sess_len;
    if pos + 2 > buf.len() {
        return None;
    }
    let cipher_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2 + cipher_len;
    if pos >= buf.len() {
        return None;
    }
    let comp_len = buf[pos] as usize;
    pos += 1 + comp_len;
    if pos + 2 > buf.len() {
        return None;
    }
    let ext_total = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
    pos += 2;
    let ext_end = (pos + ext_total).min(buf.len());
    while pos + 4 <= ext_end {
        let etype = u16::from_be_bytes([buf[pos], buf[pos + 1]]);
        let elen = u16::from_be_bytes([buf[pos + 2], buf[pos + 3]]) as usize;
        pos += 4;
        if pos + elen > ext_end {
            break;
        }
        if etype == 0x0000 && elen >= 5 {
            let mut sp = pos + 2; // list len
            let name_type = buf[sp];
            sp += 1;
            let name_len = u16::from_be_bytes([buf[sp], buf[sp + 1]]) as usize;
            sp += 2;
            if name_type == 0x00 && sp + name_len <= pos + elen {
                return std::str::from_utf8(&buf[sp..sp + name_len])
                    .ok()
                    .map(|s| s.to_string());
            }
        }
        pos += elen;
    }
    None
}

pub fn format_bytes_preview(bytes: &[u8], max_len: usize) -> String {
    let slice = &bytes[..bytes.len().min(max_len)];
    let maybe_text = match std::str::from_utf8(slice) {
        Ok(t) => Some(t),
        Err(e) => {
            let valid = e.valid_up_to();
            if valid > 0 && slice.len() - valid <= 3 {
                std::str::from_utf8(&slice[..valid]).ok()
            } else {
                None
            }
        }
    };
    if let Some(text) = maybe_text {
        if text.chars().all(|c| !c.is_control() || matches!(c, '\n' | '\r' | '\t')) {
            return text.to_string();
        }
    }
    let hex: Vec<String> = slice.iter().take(64).map(|b| format!("{:02x}", b)).collect();
    let suffix = if bytes.len() > 64 { " …" } else { "" };
    format!("[HEX {} B] {}{}", bytes.len(), hex.join(" "), suffix)
}

/// Relays a raw TCP stream bidirectionally while capturing protocol/SNI and packet frames.
#[allow(clippy::too_many_arguments)]
pub async fn relay_and_capture_tcp<C, U>(
    client: C,
    mut upstream: U,
    host: String,
    port: u16,
    store: Arc<RwLock<CaptureStore>>,
    process_name: Option<String>,
    matched_rule: Option<String>,
    initial_c2s: &[u8],
) where
    C: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    U: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let started = Instant::now();
    let (proto_label, sni) = sniff_tcp_protocol(initial_c2s);
    let display_host = sni.unwrap_or_else(|| host.clone());

    let exchange_id = if let Ok(mut st) = store.write() {
        let item = st.record_with_process(
            proto_label.clone(),
            "tcp".into(),
            display_host,
            format!(":{}", port),
            0,
            vec![("transport".into(), "TCP".into())],
            vec![],
            initial_c2s,
            b"",
            0,
            false,
            matched_rule.clone(),
            process_name,
        );
        st.set_protocol_and_port(item.id, CaptureProtocol::Tcp, port);
        if !initial_c2s.is_empty() {
            st.append_ws_frame(
                item.id,
                WsFrame {
                    id: 1,
                    timestamp_ms: chrono::Utc::now().timestamp_millis(),
                    direction: WsDirection::ClientToServer,
                    opcode: proto_label.clone(),
                    payload_preview: format_bytes_preview(initial_c2s, 512),
                    size_bytes: initial_c2s.len(),
                },
            );
        }
        item.id
    } else {
        0
    };

    if !initial_c2s.is_empty() {
        if upstream.write_all(initial_c2s).await.is_err() {
            return;
        }
    }

    let (mut c_rd, mut c_wr) = tokio::io::split(client);
    let (mut u_rd, mut u_wr) = tokio::io::split(upstream);

    let st_c = Arc::clone(&store);
    let host_c = host.clone();
    let had_init = !initial_c2s.is_empty();
    let c2s_total = initial_c2s.len();
    let c2s_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        let mut total = c2s_total;
        let mut sniffed = had_init;
        let mut seq = if had_init { 2u64 } else { 1u64 };
        let mut cur_proto = proto_label;
        loop {
            match c_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = &buf[..n];
                    if !sniffed {
                        sniffed = true;
                        let (pl, sni_opt) = sniff_tcp_protocol(chunk);
                        cur_proto = pl.clone();
                        if let Ok(mut st) = st_c.write() {
                            st.update_host_and_method(
                                exchange_id,
                                sni_opt.unwrap_or_else(|| host_c.clone()),
                                pl,
                            );
                        }
                    }
                    total += n;
                    if let Ok(mut st) = st_c.write() {
                        st.append_ws_frame(
                            exchange_id,
                            WsFrame {
                                id: seq,
                                timestamp_ms: chrono::Utc::now().timestamp_millis(),
                                direction: WsDirection::ClientToServer,
                                opcode: cur_proto.clone(),
                                payload_preview: format_bytes_preview(chunk, 512),
                                size_bytes: n,
                            },
                        );
                        seq += 1;
                    }
                    if u_wr.write_all(chunk).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = u_wr.shutdown().await;
        total
    });

    let st_s = Arc::clone(&store);
    let s2c_task = tokio::spawn(async move {
        let mut buf = [0u8; 8192];
        let mut total = 0usize;
        let mut seq = 1000u64;
        loop {
            match u_rd.read(&mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => {
                    let chunk = &buf[..n];
                    total += n;
                    if let Ok(mut st) = st_s.write() {
                        st.append_ws_frame(
                            exchange_id,
                            WsFrame {
                                id: seq,
                                timestamp_ms: chrono::Utc::now().timestamp_millis(),
                                direction: WsDirection::ServerToClient,
                                opcode: "TCP".into(),
                                payload_preview: format_bytes_preview(chunk, 512),
                                size_bytes: n,
                            },
                        );
                        seq += 1;
                    }
                    if c_wr.write_all(chunk).await.is_err() {
                        break;
                    }
                }
            }
        }
        let _ = c_wr.shutdown().await;
        total
    });

    let (c_res, s_res) = tokio::join!(c2s_task, s2c_task);
    let c_bytes = c_res.unwrap_or(c2s_total);
    let s_bytes = s_res.unwrap_or(0);
    if let Ok(mut st) = store.write() {
        st.update_transfer_stats(
            exchange_id,
            c_bytes,
            s_bytes,
            started.elapsed().as_millis() as u64,
            matched_rule,
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sniffs_ssh_resp_and_tls_sni() {
        assert_eq!(sniff_tcp_protocol(b"SSH-2.0-OpenSSH_9.6\r\n").0, "SSH");
        assert_eq!(sniff_tcp_protocol(b"*1\r\n$4\r\nPING\r\n").0, "RESP");

        // Build minimal valid TLS ClientHello with SNI `game.example.jp`.
        let host = b"game.example.jp";
        let sni_ext_len = 2 + 1 + 2 + host.len();
        let mut exts = Vec::new();
        exts.extend_from_slice(&0x0000u16.to_be_bytes());
        exts.extend_from_slice(&(sni_ext_len as u16).to_be_bytes());
        exts.extend_from_slice(&((1 + 2 + host.len()) as u16).to_be_bytes());
        exts.push(0x00);
        exts.extend_from_slice(&(host.len() as u16).to_be_bytes());
        exts.extend_from_slice(host);

        let mut ch = vec![0x16, 0x03, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x03, 0x03];
        ch.extend_from_slice(&[0u8; 32]); // random
        ch.push(0x00); // session id len
        ch.extend_from_slice(&2u16.to_be_bytes());
        ch.extend_from_slice(&0x1301u16.to_be_bytes()); // cipher
        ch.push(0x01);
        ch.push(0x00); // compression
        ch.extend_from_slice(&(exts.len() as u16).to_be_bytes());
        ch.extend_from_slice(&exts);

        let (proto, sni) = sniff_tcp_protocol(&ch);
        assert_eq!(proto, "TLS");
        assert_eq!(sni.as_deref(), Some("game.example.jp"));
    }
}
