use crate::proto::ExecuteRequest;

fn write_u32(h: &mut blake3::Hasher, v: u32) {
    h.update(&v.to_le_bytes());
}

fn write_i32(h: &mut blake3::Hasher, v: i32) {
    h.update(&v.to_le_bytes());
}

fn write_u64(h: &mut blake3::Hasher, v: u64) {
    h.update(&v.to_le_bytes());
}

fn write_bool(h: &mut blake3::Hasher, b: bool) {
    h.update(&[u8::from(b)]);
}

fn write_str(h: &mut blake3::Hasher, s: &str) {
    write_u64(h, s.len() as u64);
    h.update(s.as_bytes());
}

pub fn compute_action_key(req: &ExecuteRequest) -> String {
    let mut h = blake3::Hasher::new();

    write_str(&mut h, "many-rusts-action-key-v1");
    write_u32(&mut h, req.protocol_version);
    write_str(&mut h, &req.rustc_release);
    write_str(&mut h, &req.rustc_commit_hash);
    write_str(&mut h, &req.host_triple);
    write_str(&mut h, &req.target_triple);
    write_str(&mut h, &req.llvm_version);

    write_u64(&mut h, req.normalized_args.len() as u64);
    for arg in &req.normalized_args {
        write_str(&mut h, arg);
    }

    let mut env = req.normalized_env.clone();
    env.sort_by(|a, b| a.key.cmp(&b.key).then_with(|| a.value.cmp(&b.value)));
    write_u64(&mut h, env.len() as u64);
    for entry in &env {
        write_str(&mut h, &entry.key);
        write_str(&mut h, &entry.value);
    }

    let mut manifest = req.input_manifest.clone();
    manifest.sort_by(|a, b| {
        a.canonical_path
            .cmp(&b.canonical_path)
            .then_with(|| a.kind.cmp(&b.kind))
            .then_with(|| a.is_executable.cmp(&b.is_executable))
            .then_with(|| a.digest.cmp(&b.digest))
            .then_with(|| a.symlink_target.cmp(&b.symlink_target))
    });
    write_u64(&mut h, manifest.len() as u64);
    for entry in &manifest {
        write_str(&mut h, &entry.canonical_path);
        write_i32(&mut h, entry.kind);
        write_bool(&mut h, entry.is_executable);
        write_str(&mut h, &entry.digest);
        write_str(&mut h, &entry.symlink_target);
    }

    h.finalize().to_hex().to_string()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{EnvVar, GlibcVersion, InlineBlob, InputFile, InputKind, PROTOCOL_VERSION};

    fn sample_request() -> ExecuteRequest {
        ExecuteRequest {
            protocol_version: PROTOCOL_VERSION,
            rustc_release: "1.85.0".to_string(),
            rustc_commit_hash: "4d91de4e48198da2e33413efdcd9cd2cc0c46688".to_string(),
            host_triple: "x86_64-unknown-linux-gnu".to_string(),
            target_triple: "x86_64-unknown-linux-gnu".to_string(),
            llvm_version: "19.1".to_string(),
            normalized_args: vec![
                "--crate-name".to_string(),
                "foo".to_string(),
                "/__many_rusts__/src/lib.rs".to_string(),
            ],
            normalized_env: vec![
                EnvVar {
                    key: "CARGO_CRATE_NAME".to_string(),
                    value: "foo".to_string(),
                },
                EnvVar {
                    key: "CARGO_PKG_VERSION".to_string(),
                    value: "0.1.0".to_string(),
                },
            ],
            input_manifest: vec![
                InputFile {
                    canonical_path: "src/lib.rs".to_string(),
                    kind: InputKind::Regular as i32,
                    is_executable: false,
                    digest: "a".repeat(64),
                    symlink_target: String::new(),
                },
                InputFile {
                    canonical_path: "src/link.rs".to_string(),
                    kind: InputKind::Symlink as i32,
                    is_executable: false,
                    digest: String::new(),
                    symlink_target: "lib.rs".to_string(),
                },
            ],
            no_cache: false,
            client_glibc: Some(GlibcVersion {
                major: 2,
                minor: 39,
            }),
            local_idle_slots: 4,
            rustup_toolchain_hint: Some("stable".to_string()),
            rustc_commit_date: "2025-02-17".to_string(),
            local_speed_score: 0.0,
            inline_inputs: Vec::new(),
            estimated_duration_ms: 0,
        }
    }

    #[test]
    fn action_key_deterministic_across_env_and_manifest_order() {
        let req1 = sample_request();
        let mut req2 = sample_request();
        req2.normalized_env.reverse();
        req2.input_manifest.reverse();

        let key1 = compute_action_key(&req1);
        let key2 = compute_action_key(&req2);
        assert_eq!(key1.len(), 64);
        assert!(key1.chars().all(|c| c.is_ascii_hexdigit() && !c.is_ascii_uppercase()));
        assert_eq!(key1, key2);
    }

    #[test]
    fn action_key_ignores_non_keyed_fields() {
        let req1 = sample_request();
        let mut req2 = sample_request();
        req2.no_cache = true;
        req2.client_glibc = Some(GlibcVersion {
            major: 2,
            minor: 31,
        });
        req2.local_idle_slots = 0;
        req2.local_speed_score = 4.5;
        req2.rustup_toolchain_hint = Some("nightly-2026-01-01".to_string());
        req2.inline_inputs = vec![InlineBlob {
            digest: "b".repeat(64),
            data: b"inline-payload".to_vec(),
            is_zstd: false,
            raw_len: 0,
        }];
        req2.estimated_duration_ms = 12_345;

        assert_eq!(compute_action_key(&req1), compute_action_key(&req2));
    }

    #[test]
    fn action_key_ignores_commit_date() {
        let req1 = sample_request();
        let mut req2 = sample_request();
        req2.rustc_commit_date = "2026-11-03".to_string();
        req2.local_speed_score = 9.25;

        assert_eq!(compute_action_key(&req1), compute_action_key(&req2));
    }

    #[test]
    fn action_key_length_prefix_prevents_collision() {
        let mut req1 = sample_request();
        req1.normalized_args = vec!["ab".to_string(), "c".to_string()];

        let mut req2 = sample_request();
        req2.normalized_args = vec!["a".to_string(), "bc".to_string()];

        assert_ne!(compute_action_key(&req1), compute_action_key(&req2));

        let mut req_exec = sample_request();
        req_exec.input_manifest[0].is_executable = true;
        assert_ne!(compute_action_key(&sample_request()), compute_action_key(&req_exec));

        let mut req_kind = sample_request();
        req_kind.input_manifest[0].kind = InputKind::Symlink as i32;
        assert_ne!(compute_action_key(&sample_request()), compute_action_key(&req_kind));
    }
}
