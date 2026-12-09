use std::collections::{BTreeMap, HashMap, HashSet};
use std::fs;
use std::path::Path;

use crate::client::classify::lexical_normalize;
use crate::proto::{CANONICAL_PREFIX, EnvVar};

fn is_hard_denied_env(key: &str) -> bool {
    matches!(
        key,
        "CARGO_MAKEFLAGS"
            | "MAKEFLAGS"
            | "MFLAGS"
            | "LD_LIBRARY_PATH"
            | "MANY_RUSTS_AUTH_TOKEN"
    )
}

fn is_allowlisted_cargo_env(key: &str) -> bool {
    matches!(
        key,
        "CARGO_CRATE_NAME"
            | "CARGO_BIN_NAME"
            | "CARGO_MANIFEST_DIR"
            | "CARGO_MANIFEST_PATH"
            | "CARGO_MANIFEST_LINKS"
            | "CARGO_PRIMARY_PACKAGE"
            | "OUT_DIR"
            | "RUSTC_BOOTSTRAP"
            | "CARGO_TARGET_TMPDIR"
    ) || key.starts_with("CARGO_PKG_")
        || key.starts_with("CARGO_FEATURE_")
        || key.starts_with("CARGO_CFG_")
        || key.starts_with("CARGO_BIN_EXE_")
}

fn is_path_cargo_env(key: &str) -> bool {
    matches!(
        key,
        "CARGO_MANIFEST_DIR" | "CARGO_MANIFEST_PATH" | "OUT_DIR"
    )
}

pub fn parse_build_script_env_keys(output_file: &Path) -> Vec<String> {
    let Ok(bytes) = fs::read(output_file) else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&bytes);
    let mut keys = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim_end_matches(['\r', '\n']);
        let rest = trimmed
            .strip_prefix("cargo:rustc-env=")
            .or_else(|| trimmed.strip_prefix("cargo::rustc-env="));
        if let Some(kv) = rest
            && let Some((key, _val)) = kv.split_once('=')
            && !key.is_empty()
        {
            keys.push(key.to_string());
        }
    }
    keys
}

fn normalize_env_path_value(
    val: &str,
    out_dir_norm: Option<&str>,
    manifest_dir_norm: Option<&str>,
) -> String {
    if let Some(root) = out_dir_norm {
        if val == root {
            return format!("{CANONICAL_PREFIX}/out");
        }
        if let Some(suffix) = val
            .strip_prefix(root)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            return format!("{CANONICAL_PREFIX}/out/{suffix}");
        }
    }
    if let Some(root) = manifest_dir_norm {
        if val == root {
            return format!("{CANONICAL_PREFIX}/src");
        }
        if let Some(suffix) = val
            .strip_prefix(root)
            .and_then(|rest| rest.strip_prefix('/'))
        {
            return format!("{CANONICAL_PREFIX}/src/{suffix}");
        }
    }
    val.to_string()
}

pub fn collect_normalized_env(
    client_env: &HashMap<String, String>,
    manifest_dir: Option<&Path>,
    out_dir: Option<&Path>,
    forward_env: &[String],
) -> Vec<EnvVar> {
    let out_dir_norm = out_dir
        .map(lexical_normalize)
        .filter(|p| p != Path::new("/"));
    let manifest_dir_norm = manifest_dir
        .map(lexical_normalize)
        .filter(|p| p != Path::new("/"));

    let out_dir_str = out_dir_norm
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());
    let manifest_dir_str = manifest_dir_norm
        .as_ref()
        .map(|p| p.to_string_lossy().into_owned());

    let build_script_keys: HashSet<String> = out_dir_norm
        .as_deref()
        .and_then(Path::parent)
        .map(|parent| {
            // Legacy Cargo (< 1.100) writes build script stdout to `<OUT_DIR>/../output`;
            // Cargo >= 1.100 (new build-dir layout) writes it to `<OUT_DIR>/../run/stdout`.
            let mut keys = parse_build_script_env_keys(&parent.join("output"));
            keys.extend(parse_build_script_env_keys(
                &parent.join("run").join("stdout"),
            ));
            keys
        })
        .unwrap_or_default()
        .into_iter()
        .collect();

    let forward_set: HashSet<&str> = forward_env.iter().map(String::as_str).collect();

    let mut collected: BTreeMap<String, String> = BTreeMap::new();

    for (key, val) in client_env {
        if is_hard_denied_env(key) {
            continue;
        }
        let allowlisted = is_allowlisted_cargo_env(key);
        let from_build_script = build_script_keys.contains(key);
        let forwarded = forward_set.contains(key.as_str());

        if !allowlisted && !from_build_script && !forwarded {
            continue;
        }

        let final_val = if is_path_cargo_env(key) || from_build_script {
            normalize_env_path_value(
                val,
                out_dir_str.as_deref(),
                manifest_dir_str.as_deref(),
            )
        } else {
            val.clone()
        };

        collected.insert(key.clone(), final_val);
    }

    collected
        .into_iter()
        .map(|(key, value)| EnvVar { key, value })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn env_allowlist_excludes_build_rs_and_shell_noise() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();

        let mut client_env = HashMap::new();
        // Should be excluded
        client_env.insert("OPT_LEVEL".into(), "3".into());
        client_env.insert("DEBUG".into(), "false".into());
        client_env.insert("HOST".into(), "x86_64-unknown-linux-gnu".into());
        client_env.insert("TARGET".into(), "x86_64-unknown-linux-gnu".into());
        client_env.insert("DEP_FOO_ROOT".into(), "/usr".into());
        client_env.insert("CARGO_MAKEFLAGS".into(), "--jobserver-auth=3,4".into());
        client_env.insert("LD_LIBRARY_PATH".into(), "/tmp/lib".into());
        client_env.insert("AWS_SECRET_ACCESS_KEY".into(), "supersecret".into());

        // Should be included
        client_env.insert("CARGO_PKG_NAME".into(), "my_crate".into());
        client_env.insert("CARGO_BIN_NAME".into(), "my_bin".into());
        client_env.insert("CARGO_FEATURE_DEFAULT".into(), "1".into());
        client_env.insert("RUSTC_BOOTSTRAP".into(), "1".into());
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        client_env.insert(
            "CARGO_MANIFEST_PATH".into(),
            manifest_dir.join("Cargo.toml").to_string_lossy().into_owned(),
        );

        let forward = vec![
            "CARGO_MAKEFLAGS".to_string(),
            "LD_LIBRARY_PATH".to_string(),
        ];
        let env = collect_normalized_env(&client_env, Some(manifest_dir), None, &forward);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        for excluded in [
            "OPT_LEVEL",
            "DEBUG",
            "HOST",
            "TARGET",
            "DEP_FOO_ROOT",
            "CARGO_MAKEFLAGS",
            "LD_LIBRARY_PATH",
            "AWS_SECRET_ACCESS_KEY",
        ] {
            assert!(!map.contains_key(excluded), "{excluded} must be excluded");
        }

        assert_eq!(map.get("CARGO_PKG_NAME").map(String::as_str), Some("my_crate"));
        assert_eq!(map.get("CARGO_BIN_NAME").map(String::as_str), Some("my_bin"));
        assert_eq!(map.get("CARGO_FEATURE_DEFAULT").map(String::as_str), Some("1"));
        assert_eq!(map.get("RUSTC_BOOTSTRAP").map(String::as_str), Some("1"));
        assert_eq!(
            map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some("/__many_rusts__/src")
        );
        assert_eq!(
            map.get("CARGO_MANIFEST_PATH").map(String::as_str),
            Some("/__many_rusts__/src/Cargo.toml")
        );
    }

    #[test]
    fn env_build_script_rustc_env_and_nested_out_dir_precedence() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        let build_dir = manifest_dir.join("target/debug/build/pkg-abc");
        let out_dir = build_dir.join("out");
        fs::create_dir_all(&out_dir).unwrap();

        // <OUT_DIR>/../output declares both old `cargo:` and new `cargo::` syntax.
        // Also includes a hard-denied key to verify denylist enforcement.
        fs::write(
            build_dir.join("output"),
            format!(
                "cargo:rustc-env=GENERATED_FILE={}/gen.rs\r\n\
                 cargo::rustc-env=CUSTOM_FLAG=from_build_rs\n\
                 cargo:rustc-env=LD_LIBRARY_PATH=/bad\n\
                 cargo:rerun-if-changed=build.rs\n",
                out_dir.display()
            ),
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        client_env.insert("OUT_DIR".into(), out_dir.to_string_lossy().into_owned());
        client_env.insert(
            "GENERATED_FILE".into(),
            out_dir.join("gen.rs").to_string_lossy().into_owned(),
        );
        // Live override from client_env (.cargo/config.toml [env]) takes precedence over output file value
        client_env.insert("CUSTOM_FLAG".into(), "live_override".into());
        client_env.insert("LD_LIBRARY_PATH".into(), "/bad".into());

        let env = collect_normalized_env(&client_env, Some(manifest_dir), Some(&out_dir), &[]);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert_eq!(map.get("OUT_DIR").map(String::as_str), Some("/__many_rusts__/out"));
        // Nested OUT_DIR must normalize to /__many_rusts__/out/..., NOT /__many_rusts__/src/target/...
        assert_eq!(
            map.get("GENERATED_FILE").map(String::as_str),
            Some("/__many_rusts__/out/gen.rs")
        );
        assert_eq!(
            map.get("CUSTOM_FLAG").map(String::as_str),
            Some("live_override")
        );
        assert!(!map.contains_key("LD_LIBRARY_PATH"));
    }

    #[test]
    fn env_build_script_rustc_env_supports_cargo_1100_run_stdout_layout() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        let build_dir = manifest_dir.join("target/release/build/pkg/54af73fc62869424");
        let out_dir = build_dir.join("out");
        let run_dir = build_dir.join("run");
        fs::create_dir_all(&out_dir).unwrap();
        fs::create_dir_all(&run_dir).unwrap();

        fs::write(
            run_dir.join("stdout"),
            "cargo::rustc-env=MY_BUILD_TAG=from_cargo_1100\n",
        )
        .unwrap();

        let mut client_env = HashMap::new();
        client_env.insert("OUT_DIR".into(), out_dir.to_string_lossy().into_owned());
        client_env.insert("MY_BUILD_TAG".into(), "from_cargo_1100".into());

        let env = collect_normalized_env(&client_env, Some(manifest_dir), Some(&out_dir), &[]);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert_eq!(
            map.get("MY_BUILD_TAG").map(String::as_str),
            Some("from_cargo_1100")
        );
    }

    #[test]
    fn allowlists_cargo_bin_exe_and_target_tmpdir_verbatim() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();
        let out_dir = manifest_dir.join("target/debug/build/pkg/out");
        let bin_many_rusts = manifest_dir.join("target/debug/many-rusts");
        let bin_app = manifest_dir.join("target/debug/app_bin");
        let target_tmpdir = manifest_dir.join("target/tmp/app-123");

        let mut client_env = HashMap::new();
        client_env.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        client_env.insert("OUT_DIR".into(), out_dir.to_string_lossy().into_owned());
        client_env.insert(
            "CARGO_BIN_EXE_many-rusts".into(),
            bin_many_rusts.to_string_lossy().into_owned(),
        );
        client_env.insert(
            "CARGO_BIN_EXE_app_bin".into(),
            bin_app.to_string_lossy().into_owned(),
        );
        client_env.insert(
            "CARGO_TARGET_TMPDIR".into(),
            target_tmpdir.to_string_lossy().into_owned(),
        );

        let env = collect_normalized_env(&client_env, Some(manifest_dir), Some(&out_dir), &[]);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert_eq!(
            map.get("CARGO_MANIFEST_DIR").map(String::as_str),
            Some("/__many_rusts__/src")
        );
        assert_eq!(
            map.get("OUT_DIR").map(String::as_str),
            Some("/__many_rusts__/out")
        );
        assert_eq!(
            map.get("CARGO_BIN_EXE_many-rusts").map(String::as_str),
            Some(bin_many_rusts.to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("CARGO_BIN_EXE_app_bin").map(String::as_str),
            Some(bin_app.to_string_lossy().as_ref())
        );
        assert_eq!(
            map.get("CARGO_TARGET_TMPDIR").map(String::as_str),
            Some(target_tmpdir.to_string_lossy().as_ref())
        );
    }

    #[test]
    fn distinct_cargo_bin_exe_paths_produce_distinct_normalized_env() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();

        let mut env_a = HashMap::new();
        env_a.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        env_a.insert(
            "CARGO_BIN_EXE_app_bin".into(),
            "/workspace-a/target/debug/app_bin".into(),
        );

        let mut env_b = HashMap::new();
        env_b.insert(
            "CARGO_MANIFEST_DIR".into(),
            manifest_dir.to_string_lossy().into_owned(),
        );
        env_b.insert(
            "CARGO_BIN_EXE_app_bin".into(),
            "/workspace-b/target/debug/app_bin".into(),
        );

        let norm_a = collect_normalized_env(&env_a, Some(manifest_dir), None, &[]);
        let norm_b = collect_normalized_env(&env_b, Some(manifest_dir), None, &[]);
        assert_ne!(norm_a, norm_b);
    }

    #[test]
    fn hard_denies_many_rusts_auth_token() {
        let dir = TempDir::new().unwrap();
        let manifest_dir = dir.path();

        let mut client_env = HashMap::new();
        client_env.insert("CARGO_PKG_NAME".into(), "my_crate".into());
        client_env.insert("MANY_RUSTS_AUTH_TOKEN".into(), "super-secret-cluster-token".into());

        let forward = vec!["MANY_RUSTS_AUTH_TOKEN".to_string()];
        let env = collect_normalized_env(&client_env, Some(manifest_dir), None, &forward);
        let map: HashMap<String, String> = env.into_iter().map(|e| (e.key, e.value)).collect();

        assert!(!map.contains_key("MANY_RUSTS_AUTH_TOKEN"));
        assert_eq!(map.get("CARGO_PKG_NAME").map(String::as_str), Some("my_crate"));
    }
}
