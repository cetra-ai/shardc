pub mod types;

pub use types::*;

#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) mod bpf;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) mod classify;
#[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
pub(crate) mod supervisor;

pub fn probe_observer_support() -> ObserverSupportStatus {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        supervisor::probe_observer_support()
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        ObserverSupportStatus::UnsupportedPlatform
    }
}

pub fn run_observed(config: &ObserverConfig, cmd: &ObservedCommand) -> anyhow::Result<ObservedRun> {
    #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
    {
        supervisor::run_observed(config, cmd)
    }
    #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
    {
        let _ = (config, cmd);
        Err(anyhow::anyhow!(
            "build-script observer is not supported on this platform"
        ))
    }
}

#[cfg(all(test, target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
mod tests;

#[cfg(test)]
mod unit_tests {
    use super::*;
    use std::collections::BTreeSet;
    use std::path::PathBuf;

    #[test]
    fn types_ordering_and_constants_sanity() {
        assert_eq!(ENV_IN_BUILD_SCRIPT_OBSERVER, "SHARDC_IN_BUILD_SCRIPT_OBSERVER");
        assert_eq!(MAX_EXTERNAL_EXISTING_FILES, 8_192);
        assert_eq!(MAX_EXTERNAL_MISSING_PATHS, 16_384);
        assert_eq!(MAX_EXTERNAL_DIR_LISTINGS, 128);
        assert_eq!(MAX_EXTERNAL_DIR_LISTING_ENTRIES, 4_096);
        assert_eq!(MAX_BINFMT_SCRIPT_RECURSION, 4);
        assert_eq!(MAX_SYMLINK_DEPTH, 40);
        assert_eq!(MAX_TRACEE_PATH_BYTES, 4_096);

        let dep_root = ObservedPathSpec::DepRoot {
            env_key: "DEP_FOO_INCLUDE".to_string(),
            rel_path: String::new(),
        };
        let dep_sub = ObservedPathSpec::DepRoot {
            env_key: "DEP_FOO_INCLUDE".to_string(),
            rel_path: "foo.h".to_string(),
        };
        let abs_usr = ObservedPathSpec::Absolute(PathBuf::from("/usr/include/stdio.h"));

        let mut specs = BTreeSet::new();
        specs.insert(dep_sub.clone());
        specs.insert(abs_usr.clone());
        specs.insert(dep_root.clone());
        specs.insert(dep_sub.clone());
        assert_eq!(
            specs.into_iter().collect::<Vec<_>>(),
            vec![abs_usr.clone(), dep_root.clone(), dep_sub.clone()]
        );

        let obs_file = RawExternalObs::FileExists {
            spec: abs_usr.clone(),
            local_path: PathBuf::from("/usr/include/stdio.h"),
        };
        let obs_dir = RawExternalObs::DirExists {
            spec: dep_root.clone(),
        };
        let obs_missing = RawExternalObs::PathMissing {
            spec: dep_sub.clone(),
            follow_symlinks: true,
        };
        let obs_symlink = RawExternalObs::SymlinkTarget {
            spec: ObservedPathSpec::Absolute(PathBuf::from("/lib")),
            target: PathBuf::from("usr/lib"),
        };
        let obs_path_exe = RawExternalObs::PathExecutable {
            name: "pkg-config".to_string(),
            resolved_path: Some(PathBuf::from("/usr/bin/pkg-config")),
        };
        let obs_listing = RawExternalObs::DirListing {
            spec: dep_root,
            local_path: PathBuf::from("/opt/foo/include"),
        };

        let mut set_a = BTreeSet::new();
        set_a.insert(obs_listing.clone());
        set_a.insert(obs_path_exe.clone());
        set_a.insert(obs_symlink.clone());
        set_a.insert(obs_missing.clone());
        set_a.insert(obs_dir.clone());
        set_a.insert(obs_file.clone());
        set_a.insert(obs_file.clone());

        let mut set_b = BTreeSet::new();
        set_b.insert(obs_file);
        set_b.insert(obs_dir);
        set_b.insert(obs_missing);
        set_b.insert(obs_symlink);
        set_b.insert(obs_path_exe);
        set_b.insert(obs_listing);

        assert_eq!(set_a.len(), 6);
        assert_eq!(
            set_a.into_iter().collect::<Vec<_>>(),
            set_b.into_iter().collect::<Vec<_>>()
        );
    }

    #[test]
    fn probe_and_run_compile_under_d_warnings() {
        let status = probe_observer_support();
        #[cfg(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64")))]
        assert!(
            matches!(
                status,
                ObserverSupportStatus::Supported | ObserverSupportStatus::Unavailable(_)
            ),
            "unexpected Linux probe status: {status:?}"
        );
        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        assert_eq!(status, ObserverSupportStatus::UnsupportedPlatform);

        let _run_fn: fn(&ObserverConfig, &ObservedCommand) -> anyhow::Result<ObservedRun> =
            run_observed;

        #[cfg(not(all(target_os = "linux", any(target_arch = "x86_64", target_arch = "aarch64"))))]
        {
            let config = ObserverConfig {
                manifest_dir: PathBuf::from("/tmp/manifest"),
                out_dir: PathBuf::from("/tmp/out"),
                private_tmp_parent: PathBuf::from("/tmp/private"),
                real_binary_path: PathBuf::from("/tmp/build-script-build.shardc-real"),
                rustc_sysroot: None,
                cargo_host_target_lib_dirs: Vec::new(),
                relocatable_dep_roots: Vec::new(),
                shardc_readonly_paths: Vec::new(),
                shardc_rw_dirs: Vec::new(),
                shardc_staging_dir: None,
                daemon_socket_path: None,
                daemon_socket_parent_dir: None,
                outer_path_entries: Vec::new(),
                allow_tier2: true,
                allow_failed_git_probe: false,
                private_jobserver_tokens: None,
            };
            let cmd = ObservedCommand {
                program: config.real_binary_path.clone(),
                args: Vec::new(),
                current_dir: config.manifest_dir.clone(),
                env: Vec::new(),
            };
            let err = run_observed(&config, &cmd).expect_err("non-Linux run_observed should error");
            assert!(!err.to_string().is_empty());
        }
    }
}
