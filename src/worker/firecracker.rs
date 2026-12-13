use std::time::Duration;

use anyhow::Context;
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt as _, AsyncReadExt as _, AsyncWriteExt as _, BufReader};
use tokio::net::UnixStream;

const MAX_HTTP_HEADER_BYTES: usize = 64 * 1024;
const MAX_HTTP_BODY_BYTES: usize = 64 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FirecrackerMachineConfig {
    pub vcpu_count: u32,
    pub mem_size_mib: u32,
    pub smt: bool,
    pub track_dirty_pages: bool,
}

pub struct FirecrackerApiClient {
    reader: BufReader<UnixStream>,
}

impl FirecrackerApiClient {
    pub fn from_stream(stream: UnixStream) -> Self {
        Self {
            reader: BufReader::new(stream),
        }
    }

    pub async fn put_machine_config(
        &mut self,
        cfg: &FirecrackerMachineConfig,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let body = serde_json::to_vec(cfg).context("failed to serialize machine-config")?;
        self.request("PUT", "/machine-config", &body, timeout).await
    }

    pub async fn put_boot_source(
        &mut self,
        kernel_image_path: &str,
        boot_args: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "kernel_image_path": kernel_image_path,
            "boot_args": boot_args,
        }))?;
        self.request("PUT", "/boot-source", &body, timeout).await
    }

    pub async fn put_drive(
        &mut self,
        drive_id: &str,
        path_on_host: &str,
        is_root_device: bool,
        is_read_only: bool,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        validate_drive_id(drive_id)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "drive_id": drive_id,
            "path_on_host": path_on_host,
            "is_root_device": is_root_device,
            "is_read_only": is_read_only,
        }))?;
        let path = format!("/drives/{drive_id}");
        self.request("PUT", &path, &body, timeout).await
    }

    pub async fn patch_drive(
        &mut self,
        drive_id: &str,
        path_on_host: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        validate_drive_id(drive_id)?;
        let body = serde_json::to_vec(&serde_json::json!({
            "drive_id": drive_id,
            "path_on_host": path_on_host,
        }))?;
        let path = format!("/drives/{drive_id}");
        self.request("PATCH", &path, &body, timeout).await
    }

    pub async fn put_vsock(
        &mut self,
        guest_cid: u32,
        uds_path: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "guest_cid": guest_cid,
            "uds_path": uds_path,
        }))?;
        self.request("PUT", "/vsock", &body, timeout).await
    }

    pub async fn put_balloon(
        &mut self,
        amount_mib: u32,
        deflate_on_oom: bool,
        stats_polling_interval_s: u32,
        free_page_reporting: bool,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "amount_mib": amount_mib,
            "deflate_on_oom": deflate_on_oom,
            "stats_polling_interval_s": stats_polling_interval_s,
            "free_page_reporting": free_page_reporting,
        }))?;
        self.request("PUT", "/balloon", &body, timeout).await
    }

    pub async fn put_entropy(&mut self, timeout: Duration) -> anyhow::Result<()> {
        self.request("PUT", "/entropy", b"{}", timeout).await
    }

    pub async fn instance_start(&mut self, timeout: Duration) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "action_type": "InstanceStart",
        }))?;
        self.request("PUT", "/actions", &body, timeout).await
    }

    pub async fn pause_vm(&mut self, timeout: Duration) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "state": "Paused",
        }))?;
        self.request("PATCH", "/vm", &body, timeout).await
    }

    pub async fn resume_vm(&mut self, timeout: Duration) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "state": "Resumed",
        }))?;
        self.request("PATCH", "/vm", &body, timeout).await
    }

    pub async fn create_snapshot(
        &mut self,
        snapshot_path: &str,
        mem_file_path: &str,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "snapshot_type": "Full",
            "snapshot_path": snapshot_path,
            "mem_file_path": mem_file_path,
        }))?;
        self.request("PUT", "/snapshot/create", &body, timeout)
            .await
    }

    pub async fn load_snapshot(
        &mut self,
        snapshot_path: &str,
        mem_file_path: &str,
        resume_vm: bool,
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let body = serde_json::to_vec(&serde_json::json!({
            "snapshot_path": snapshot_path,
            "mem_backend": {
                "backend_type": "File",
                "backend_path": mem_file_path,
            },
            "track_dirty_pages": false,
            "resume_vm": resume_vm,
        }))?;
        self.request("PUT", "/snapshot/load", &body, timeout).await
    }

    async fn request(
        &mut self,
        method: &str,
        path: &str,
        body: &[u8],
        timeout: Duration,
    ) -> anyhow::Result<()> {
        let header = format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: keep-alive\r\n\r\n",
            body.len()
        );

        let fut = async {
            let stream = self.reader.get_mut();
            stream
                .write_all(header.as_bytes())
                .await
                .with_context(|| format!("failed to write HTTP headers for {method} {path}"))?;
            if !body.is_empty() {
                stream
                    .write_all(body)
                    .await
                    .with_context(|| format!("failed to write HTTP body for {method} {path}"))?;
            }
            stream
                .flush()
                .await
                .with_context(|| format!("failed to flush HTTP request for {method} {path}"))?;

            let raw_headers = read_http_headers_bounded(&mut self.reader)
                .await
                .with_context(|| format!("failed to read HTTP response headers for {method} {path}"))?;

            let (status, content_length, is_chunked) = parse_http_headers(&raw_headers)?;

            let resp_body = if is_chunked {
                read_chunked_body_bounded(&mut self.reader).await?
            } else if let Some(len) = content_length {
                anyhow::ensure!(
                    len <= MAX_HTTP_BODY_BYTES,
                    "Firecracker HTTP response body length {len} exceeds cap {MAX_HTTP_BODY_BYTES}"
                );
                let mut buf = vec![0u8; len];
                if len > 0 {
                    self.reader.read_exact(&mut buf).await.with_context(|| {
                        format!("failed to read {len}-byte HTTP body for {method} {path}")
                    })?;
                }
                buf
            } else {
                Vec::new()
            };

            if (200..=299).contains(&status) {
                Ok(())
            } else {
                let text = String::from_utf8_lossy(&resp_body);
                anyhow::bail!(
                    "Firecracker API {method} {path} returned HTTP {status}: {}",
                    text.trim()
                );
            }
        };

        tokio::time::timeout(timeout, fut)
            .await
            .with_context(|| format!("Firecracker API {method} {path} timed out after {timeout:?}"))?
    }
}

fn validate_drive_id(drive_id: &str) -> anyhow::Result<()> {
    anyhow::ensure!(
        !drive_id.is_empty()
            && drive_id
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'),
        "invalid Firecracker drive_id {drive_id:?}"
    );
    Ok(())
}

async fn read_line_bounded(reader: &mut BufReader<UnixStream>, max_len: usize) -> anyhow::Result<Vec<u8>> {
    let mut line = Vec::new();
    loop {
        let avail = reader.fill_buf().await?;
        if avail.is_empty() {
            anyhow::bail!("unexpected EOF while reading Firecracker HTTP line");
        }
        if let Some(pos) = avail.iter().position(|&b| b == b'\n') {
            let chunk = &avail[..=pos];
            anyhow::ensure!(
                line.len() + chunk.len() <= max_len,
                "Firecracker HTTP line exceeded cap of {max_len} bytes"
            );
            line.extend_from_slice(chunk);
            reader.consume(pos + 1);
            return Ok(line);
        }
        let n = avail.len();
        anyhow::ensure!(
            line.len() + n <= max_len,
            "Firecracker HTTP line exceeded cap of {max_len} bytes"
        );
        line.extend_from_slice(avail);
        reader.consume(n);
    }
}

async fn read_http_headers_bounded(reader: &mut BufReader<UnixStream>) -> anyhow::Result<Vec<u8>> {
    let mut header_buf = Vec::new();
    loop {
        let remaining = MAX_HTTP_HEADER_BYTES.saturating_sub(header_buf.len());
        anyhow::ensure!(
            remaining > 0,
            "Firecracker HTTP response headers exceeded cap of {MAX_HTTP_HEADER_BYTES} bytes"
        );
        let line = read_line_bounded(reader, remaining).await?;
        let is_empty_line = line == b"\r\n" || line == b"\n";
        header_buf.extend_from_slice(&line);
        if is_empty_line {
            return Ok(header_buf);
        }
    }
}

fn parse_http_headers(raw: &[u8]) -> anyhow::Result<(u16, Option<usize>, bool)> {
    let text = std::str::from_utf8(raw).context("Firecracker HTTP headers are not valid UTF-8")?;
    let mut lines = text.lines();
    let status_line = lines
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status line"))?;
    let mut parts = status_line.split_whitespace();
    let proto = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("malformed HTTP status line {status_line:?}"))?;
    anyhow::ensure!(
        proto.starts_with("HTTP/1."),
        "unexpected HTTP version in status line {status_line:?}"
    );
    let status_str = parts
        .next()
        .ok_or_else(|| anyhow::anyhow!("missing HTTP status code in {status_line:?}"))?;
    let status = status_str
        .parse::<u16>()
        .with_context(|| format!("invalid HTTP status code {status_str:?}"))?;

    let mut content_length = None;
    let mut is_chunked = false;
    for line in lines {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        if let Some((name, value)) = trimmed.split_once(':') {
            let name_lower = name.trim().to_ascii_lowercase();
            let val_trim = value.trim();
            if name_lower == "content-length" {
                content_length = Some(
                    val_trim
                        .parse::<usize>()
                        .with_context(|| format!("invalid Content-Length {val_trim:?}"))?,
                );
            } else if name_lower == "transfer-encoding"
                && val_trim.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    Ok((status, content_length, is_chunked))
}

async fn read_chunked_body_bounded(reader: &mut BufReader<UnixStream>) -> anyhow::Result<Vec<u8>> {
    let mut body = Vec::new();
    let mut trailer_budget = MAX_HTTP_HEADER_BYTES;
    loop {
        let size_line_bytes = read_line_bounded(reader, 1024).await?;
        let size_line = std::str::from_utf8(&size_line_bytes)
            .context("invalid UTF-8 in HTTP chunk size")?
            .trim();
        let hex_part = size_line.split(';').next().unwrap_or(size_line).trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .with_context(|| format!("invalid HTTP chunk size {size_line:?}"))?;
        if chunk_len == 0 {
            // Drain optional trailer lines until empty line.
            loop {
                let trailer = read_line_bounded(reader, trailer_budget).await?;
                trailer_budget = trailer_budget.saturating_sub(trailer.len());
                if trailer == b"\r\n" || trailer == b"\n" {
                    break;
                }
            }
            return Ok(body);
        }
        anyhow::ensure!(
            body.len().saturating_add(chunk_len) <= MAX_HTTP_BODY_BYTES,
            "Firecracker chunked response exceeded cap of {MAX_HTTP_BODY_BYTES} bytes"
        );
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader.read_exact(&mut body[start..]).await?;
        let crlf = read_line_bounded(reader, 2).await?;
        anyhow::ensure!(
            crlf == b"\r\n" || crlf == b"\n",
            "expected CRLF after HTTP chunk payload"
        );
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;
    use tokio::io::BufReader;

    async fn read_http_request(
        reader: &mut BufReader<UnixStream>,
    ) -> (String, String, serde_json::Value) {
        let mut req_line = String::new();
        reader.read_line(&mut req_line).await.unwrap();
        let mut parts = req_line.split_whitespace();
        let method = parts.next().unwrap().to_string();
        let path = parts.next().unwrap().to_string();

        let mut content_len = 0usize;
        loop {
            let mut hline = String::new();
            reader.read_line(&mut hline).await.unwrap();
            if hline == "\r\n" || hline == "\n" {
                break;
            }
            if let Some((k, v)) = hline.split_once(':')
                && k.trim().eq_ignore_ascii_case("content-length")
            {
                content_len = v.trim().parse::<usize>().unwrap();
            }
        }
        let mut body = vec![0u8; content_len];
        reader.read_exact(&mut body).await.unwrap();
        let json: serde_json::Value = serde_json::from_slice(&body).unwrap();
        (method, path, json)
    }

    #[tokio::test]
    async fn firecracker_http_client_handles_keepalive_204_and_400_fault_over_uds() {
        let (client_stream, server_stream) = UnixStream::pair().unwrap();

        let server = tokio::spawn(async move {
            let mut reader = BufReader::new(server_stream);
            let mut seen = Vec::new();

            // 13 sequential requests over the single keep-alive UDS connection;
            // the 13th returns HTTP 400 with a JSON fault body.
            for idx in 0..13 {
                let (method, path, json) = read_http_request(&mut reader).await;
                seen.push((method, path, json));

                if idx < 11 {
                    reader
                        .get_mut()
                        .write_all(b"HTTP/1.1 204 No Content\r\nConnection: keep-alive\r\n\r\n")
                        .await
                        .unwrap();
                } else if idx == 11 {
                    // Exercise Transfer-Encoding: chunked 200 OK response too.
                    reader
                        .get_mut()
                        .write_all(
                            b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
                        )
                        .await
                        .unwrap();
                } else {
                    let err_body = br#"{"fault_message":"Invalid drive path"}"#;
                    let resp = format!(
                        "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
                        err_body.len()
                    );
                    reader.get_mut().write_all(resp.as_bytes()).await.unwrap();
                    reader.get_mut().write_all(err_body).await.unwrap();
                }
                reader.get_mut().flush().await.unwrap();
            }
            seen
        });

        let mut fc = FirecrackerApiClient::from_stream(client_stream);
        let t = Duration::from_secs(2);

        fc.put_machine_config(
            &FirecrackerMachineConfig {
                vcpu_count: 4,
                mem_size_mib: 2048,
                smt: false,
                track_dirty_pages: false,
            },
            t,
        )
        .await
        .unwrap();
        fc.put_boot_source("/kernel", "console=ttyS0", t).await.unwrap();
        fc.put_drive("rootfs", "/drives/rootfs.erofs", true, true, t)
            .await
            .unwrap();
        fc.patch_drive("tc0", "/drives/tc0.erofs", t).await.unwrap();
        fc.put_vsock(3, "./v.sock", t).await.unwrap();
        fc.put_balloon(0, false, 0, true, t).await.unwrap();
        fc.put_entropy(t).await.unwrap();
        fc.instance_start(t).await.unwrap();
        fc.pause_vm(t).await.unwrap();
        fc.resume_vm(t).await.unwrap();
        fc.create_snapshot("/snapshot/vm.state", "/snapshot/vm.mem", t)
            .await
            .unwrap();
        fc.load_snapshot("/snapshot/vm.state", "/snapshot/vm.mem", true, t)
            .await
            .unwrap();

        let err = fc
            .patch_drive("tc1", "/drives/bad.erofs", t)
            .await
            .expect_err("HTTP 400 must fail");
        let err_str = err.to_string();
        assert!(err_str.contains("400"), "unexpected error: {err_str}");
        assert!(
            err_str.contains("Invalid drive path"),
            "unexpected error: {err_str}"
        );

        let seen = server.await.unwrap();
        assert_eq!(seen.len(), 13);
        assert_eq!(
            seen[0],
            (
                "PUT".into(),
                "/machine-config".into(),
                serde_json::json!({
                    "vcpu_count": 4,
                    "mem_size_mib": 2048,
                    "smt": false,
                    "track_dirty_pages": false,
                })
            )
        );
        assert_eq!(
            seen[1],
            (
                "PUT".into(),
                "/boot-source".into(),
                serde_json::json!({
                    "kernel_image_path": "/kernel",
                    "boot_args": "console=ttyS0",
                })
            )
        );
        assert_eq!(
            seen[2],
            (
                "PUT".into(),
                "/drives/rootfs".into(),
                serde_json::json!({
                    "drive_id": "rootfs",
                    "path_on_host": "/drives/rootfs.erofs",
                    "is_root_device": true,
                    "is_read_only": true,
                })
            )
        );
        assert_eq!(
            seen[3],
            (
                "PATCH".into(),
                "/drives/tc0".into(),
                serde_json::json!({
                    "drive_id": "tc0",
                    "path_on_host": "/drives/tc0.erofs",
                })
            )
        );
        assert_eq!(
            seen[4],
            (
                "PUT".into(),
                "/vsock".into(),
                serde_json::json!({
                    "guest_cid": 3,
                    "uds_path": "./v.sock",
                })
            )
        );
        assert_eq!(
            seen[5],
            (
                "PUT".into(),
                "/balloon".into(),
                serde_json::json!({
                    "amount_mib": 0,
                    "deflate_on_oom": false,
                    "stats_polling_interval_s": 0,
                    "free_page_reporting": true,
                })
            )
        );
        assert_eq!(
            seen[6],
            ("PUT".into(), "/entropy".into(), serde_json::json!({}))
        );
        assert_eq!(
            seen[7],
            (
                "PUT".into(),
                "/actions".into(),
                serde_json::json!({ "action_type": "InstanceStart" })
            )
        );
        assert_eq!(
            seen[8],
            (
                "PATCH".into(),
                "/vm".into(),
                serde_json::json!({ "state": "Paused" })
            )
        );
        assert_eq!(
            seen[9],
            (
                "PATCH".into(),
                "/vm".into(),
                serde_json::json!({ "state": "Resumed" })
            )
        );
        assert_eq!(
            seen[10],
            (
                "PUT".into(),
                "/snapshot/create".into(),
                serde_json::json!({
                    "snapshot_type": "Full",
                    "snapshot_path": "/snapshot/vm.state",
                    "mem_file_path": "/snapshot/vm.mem",
                })
            )
        );
        assert_eq!(
            seen[11],
            (
                "PUT".into(),
                "/snapshot/load".into(),
                serde_json::json!({
                    "snapshot_path": "/snapshot/vm.state",
                    "mem_backend": {
                        "backend_type": "File",
                        "backend_path": "/snapshot/vm.mem",
                    },
                    "track_dirty_pages": false,
                    "resume_vm": true,
                })
            )
        );
    }
}
