#![feature(rustc_private)]

extern crate rustc_codegen_llvm;
extern crate rustc_codegen_ssa;
#[allow(unused_extern_crates)]
extern crate rustc_driver;
extern crate rustc_errors;
extern crate rustc_metadata;
extern crate rustc_middle;
extern crate rustc_session;
extern crate rustc_structures;

use std::any::Any;
use std::cmp::Reverse;
use std::collections::HashSet;
use std::fmt::Write as _;
use std::fs;
use std::io::{BufRead, BufReader, Write};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::sync::{Mutex, OnceLock};

use rustc_codegen_llvm::LlvmCodegenBackend;
use rustc_codegen_ssa::traits::CodegenBackend;
use rustc_codegen_ssa::{CompiledModule, CompiledModules, CrateInfo, ModuleKind, TargetConfig};
use rustc_errors::DiagCtxtHandle;
use rustc_metadata::EncodedMetadata;
use rustc_metadata::creader::MetadataLoaderDyn;
#[cfg(many_rusts_rustc_102)]
use rustc_middle::dep_graph::IncrCompSession;
#[cfg(not(many_rusts_rustc_102))]
use rustc_middle::dep_graph::WorkProductMap;
use rustc_middle::mono::{CodegenUnit, MonoItemPartitions};
use rustc_middle::ty::TyCtxt;
use rustc_middle::util::Providers;
#[cfg(many_rusts_rustc_102)]
use rustc_session::config::{OutputFilenames, PrintRequest};
#[cfg(not(many_rusts_rustc_102))]
use rustc_session::config::{OutputFilenames, OutputType, PrintRequest};
#[cfg(many_rusts_rustc_102)]
use rustc_session::output::OutputType;
#[cfg(many_rusts_rustc_102)]
use rustc_session::{CodegenBackendInit, EarlySession, Session};
#[cfg(not(many_rusts_rustc_102))]
use rustc_session::{CodegenBackendInit, EarlySession, IncrCompSession, Session};
use rustc_structures::CrateType;

const ENV_CGU_MODE: &str = "MANY_RUSTS_CGU_MODE";
const ENV_CGU_SHARD: &str = "MANY_RUSTS_CGU_SHARD";
const ENV_CGU_SHARD_DIR: &str = "MANY_RUSTS_CGU_SHARD_DIR";
const ENV_CGU_IPC_SOCKET: &str = "MANY_RUSTS_CGU_IPC_SOCKET";
const ENV_CGU_SENTINEL: &str = "MANY_RUSTS_CGU_SENTINEL";
const SHARD_MANIFEST_FILENAME: &str = "shard_manifest.tsv";
const IMPORTED_MANIFEST_FILENAME: &str = "imported_manifest.tsv";

static ORIG_COLLECT: OnceLock<for<'tcx> fn(TyCtxt<'tcx>, ()) -> MonoItemPartitions<'tcx>> =
    OnceLock::new();
static ALL_CGU_NAMES: Mutex<Option<Vec<String>>> = Mutex::new(None);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Mode {
    Passthrough,
    Shard,
    Assemble,
}

struct ImportedModule {
    cgu_name: String,
    object_file: String,
    global_asm_file: Option<String>,
    dwarf_file: Option<String>,
}

struct ManyRustsCodegenBackend {
    inner: Box<dyn CodegenBackend>,
}

#[unsafe(no_mangle)]
pub fn __rustc_codegen_backend() -> Box<dyn CodegenBackend> {
    Box::new(ManyRustsCodegenBackend {
        inner: LlvmCodegenBackend::new(),
    })
}

fn parse_mode() -> Result<Mode, String> {
    match std::env::var(ENV_CGU_MODE) {
        Err(std::env::VarError::NotPresent) => Ok(Mode::Passthrough),
        Err(std::env::VarError::NotUnicode(_)) => {
            Err(format!("{ENV_CGU_MODE} contains non-UTF-8 data"))
        }
        Ok(val) if val.is_empty() => Ok(Mode::Passthrough),
        Ok(val) if val == "shard" => Ok(Mode::Shard),
        Ok(val) if val == "assemble" => Ok(Mode::Assemble),
        Ok(other) => Err(format!("invalid {ENV_CGU_MODE}: {other:?}")),
    }
}

fn parse_shard() -> Result<(usize, usize), String> {
    let raw = std::env::var(ENV_CGU_SHARD)
        .map_err(|e| format!("missing or invalid {ENV_CGU_SHARD}: {e}"))?;
    let (idx_str, total_str) = raw
        .split_once('/')
        .ok_or_else(|| format!("invalid {ENV_CGU_SHARD} {raw:?}: expected <idx>/<total>"))?;
    let idx = idx_str
        .parse::<usize>()
        .map_err(|e| format!("invalid shard index in {ENV_CGU_SHARD} {raw:?}: {e}"))?;
    let total = total_str
        .parse::<usize>()
        .map_err(|e| format!("invalid shard total in {ENV_CGU_SHARD} {raw:?}: {e}"))?;
    if total < 2 {
        return Err(format!(
            "invalid {ENV_CGU_SHARD} {raw:?}: shard total must be >= 2"
        ));
    }
    if idx >= total {
        return Err(format!(
            "invalid {ENV_CGU_SHARD} {raw:?}: shard index {idx} >= total {total}"
        ));
    }
    Ok((idx, total))
}

fn require_non_empty_env(name: &str) -> Result<PathBuf, String> {
    let val = std::env::var(name).map_err(|e| format!("missing or invalid {name}: {e}"))?;
    if val.is_empty() {
        return Err(format!("{name} must not be empty"));
    }
    Ok(PathBuf::from(val))
}

fn fail_with_sentinel(dcx: DiagCtxtHandle<'_>, msg: &str) -> ! {
    if let Ok(path) = std::env::var(ENV_CGU_SENTINEL) {
        if !path.is_empty() {
            let _ = fs::write(&path, msg);
        }
    }
    dcx.fatal(msg.to_string())
}

fn is_safe_filename(name: &str) -> bool {
    !name.is_empty()
        && name != "."
        && name != ".."
        && !name.contains('/')
        && !name.contains('\\')
        && !name.bytes().any(|b| b < 0x20)
}

fn clone_cgu<'tcx>(cgu: &CodegenUnit<'tcx>) -> CodegenUnit<'tcx> {
    let mut cloned = CodegenUnit::new(cgu.name());
    if cgu.is_primary() {
        cloned.make_primary();
    }
    if cgu.is_code_coverage_dead_code_cgu() {
        cloned.make_code_coverage_dead_code_cgu();
    }
    cloned.set_symbol_name(cgu.symbol_name());
    cloned
        .items_mut()
        .extend(cgu.items().iter().map(|(&k, &v)| (k, v)));
    cloned.compute_size_estimate();
    cloned
}

fn sharded_collect<'tcx>(tcx: TyCtxt<'tcx>, arg: ()) -> MonoItemPartitions<'tcx> {
    let orig = ORIG_COLLECT
        .get()
        .expect("ORIG_COLLECT not initialized before sharded_collect");
    let mut parts = orig(tcx, arg);

    match parse_mode() {
        Ok(Mode::Passthrough) => return parts,
        Ok(Mode::Shard | Mode::Assemble) => {}
        Err(msg) => fail_with_sentinel(tcx.dcx(), &msg),
    }

    let (shard_idx, shard_total) = match parse_shard() {
        Ok(v) => v,
        Err(msg) => fail_with_sentinel(tcx.dcx(), &msg),
    };

    let mut indices: Vec<usize> = (0..parts.codegen_units.len()).collect();
    indices.sort_by(|&a, &b| {
        let ca = &parts.codegen_units[a];
        let cb = &parts.codegen_units[b];
        Reverse(ca.size_estimate())
            .cmp(&Reverse(cb.size_estimate()))
            .then_with(|| ca.name().as_str().cmp(cb.name().as_str()))
    });

    let all_cgu_names: Vec<String> = indices
        .iter()
        .map(|&i| parts.codegen_units[i].name().as_str().to_string())
        .collect();
    *ALL_CGU_NAMES.lock().unwrap_or_else(|e| e.into_inner()) = Some(all_cgu_names);

    let kept: Vec<CodegenUnit<'tcx>> = indices
        .iter()
        .enumerate()
        .filter(|(rank, _)| rank % shard_total == shard_idx)
        .map(|(_, &i)| clone_cgu(&parts.codegen_units[i]))
        .collect();

    parts.codegen_units = tcx.arena.alloc_from_iter(kept);
    parts
}

fn copy_file(src: &Path, dst: &Path) -> Result<(), String> {
    if let Some(parent) = dst.parent() {
        fs::create_dir_all(parent)
            .map_err(|e| format!("failed to create dir {}: {e}", parent.display()))?;
    }
    fs::copy(src, dst)
        .map_err(|e| format!("failed to copy {} -> {}: {e}", src.display(), dst.display()))?;
    // CAS blobs are stored read-only (0o444); ensure the copied output in `emit_dir`
    // is writable so `rustc` does not reject it as read-only during assembly.
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dst, fs::Permissions::from_mode(0o644))
            .map_err(|e| format!("failed to chmod 0o644 {}: {e}", dst.display()))?;
    }
    Ok(())
}

fn parse_imported_manifest(contents: &str) -> Result<Vec<ImportedModule>, String> {
    let mut version_seen = false;
    let mut modules = Vec::new();

    for (line_idx, line) in contents.lines().enumerate() {
        let line_no = line_idx + 1;
        let fields: Vec<&str> = line.split('\t').collect();
        match fields.first().copied() {
            Some("VERSION") => {
                if fields.len() != 2 || fields[1] != "1" {
                    return Err(format!(
                        "invalid VERSION record at line {line_no} of {IMPORTED_MANIFEST_FILENAME}"
                    ));
                }
                if version_seen {
                    return Err(format!(
                        "duplicate VERSION record at line {line_no} of {IMPORTED_MANIFEST_FILENAME}"
                    ));
                }
                version_seen = true;
            }
            Some("MODULE") => {
                if fields.len() != 5 {
                    return Err(format!(
                        "invalid MODULE record field count ({}) at line {line_no} of {IMPORTED_MANIFEST_FILENAME}",
                        fields.len()
                    ));
                }
                let cgu_name = fields[1];
                let obj_file = fields[2];
                let asm_file = fields[3];
                let dwo_file = fields[4];

                if cgu_name.is_empty() {
                    return Err(format!(
                        "empty cgu_name at line {line_no} of {IMPORTED_MANIFEST_FILENAME}"
                    ));
                }
                if !is_safe_filename(obj_file) {
                    return Err(format!(
                        "unsafe object filename {obj_file:?} at line {line_no} of {IMPORTED_MANIFEST_FILENAME}"
                    ));
                }
                let global_asm_file = if asm_file.is_empty() {
                    None
                } else {
                    if !is_safe_filename(asm_file) {
                        return Err(format!(
                            "unsafe global_asm filename {asm_file:?} at line {line_no} of {IMPORTED_MANIFEST_FILENAME}"
                        ));
                    }
                    Some(asm_file.to_string())
                };
                let dwarf_file = if dwo_file.is_empty() {
                    None
                } else {
                    if !is_safe_filename(dwo_file) {
                        return Err(format!(
                            "unsafe dwarf filename {dwo_file:?} at line {line_no} of {IMPORTED_MANIFEST_FILENAME}"
                        ));
                    }
                    Some(dwo_file.to_string())
                };

                modules.push(ImportedModule {
                    cgu_name: cgu_name.to_string(),
                    object_file: obj_file.to_string(),
                    global_asm_file,
                    dwarf_file,
                });
            }
            other => {
                return Err(format!(
                    "unknown record tag {:?} at line {line_no} of {IMPORTED_MANIFEST_FILENAME}",
                    other.unwrap_or("")
                ));
            }
        }
    }

    if !version_seen {
        return Err(format!(
            "missing VERSION\\t1 header in {IMPORTED_MANIFEST_FILENAME}"
        ));
    }

    Ok(modules)
}

fn export_shard(
    compiled: &CompiledModules,
    shard_idx: usize,
    shard_total: usize,
    shard_dir: &Path,
) -> Result<(), String> {
    fs::create_dir_all(shard_dir)
        .map_err(|e| format!("failed to create shard dir {}: {e}", shard_dir.display()))?;

    let all_cgu_names = ALL_CGU_NAMES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default();

    let mut manifest = String::new();
    let _ = writeln!(manifest, "VERSION\t1");
    let _ = writeln!(manifest, "SHARD\t{shard_idx}\t{shard_total}");
    for name in &all_cgu_names {
        let _ = writeln!(manifest, "ALL_CGU\t{name}");
    }

    for module in &compiled.modules {
        let cgu_name = &module.name;
        if !is_safe_filename(cgu_name) {
            return Err(format!("unsafe CGU name {cgu_name:?} in compiled modules"));
        }
        let obj_src = module
            .object
            .as_ref()
            .ok_or_else(|| format!("compiled module {cgu_name:?} has object == None"))?;
        let obj_filename = format!("{cgu_name}.o");
        copy_file(obj_src, &shard_dir.join(&obj_filename))?;

        let asm_filename = if let Some(asm_src) = &module.global_asm_object {
            let name = format!("{cgu_name}.asm.o");
            copy_file(asm_src, &shard_dir.join(&name))?;
            name
        } else {
            String::new()
        };

        let dwo_filename = if let Some(dwo_src) = &module.dwarf_object {
            let name = format!("{cgu_name}.dwo");
            copy_file(dwo_src, &shard_dir.join(&name))?;
            name
        } else {
            String::new()
        };

        let _ = writeln!(
            manifest,
            "MODULE\t{cgu_name}\t{obj_filename}\t{asm_filename}\t{dwo_filename}"
        );
    }

    let tmp_path = shard_dir.join(format!(".{SHARD_MANIFEST_FILENAME}.tmp"));
    let final_path = shard_dir.join(SHARD_MANIFEST_FILENAME);
    fs::write(&tmp_path, manifest.as_bytes())
        .map_err(|e| format!("failed to write {}: {e}", tmp_path.display()))?;
    fs::rename(&tmp_path, &final_path).map_err(|e| {
        format!(
            "failed to rename {} -> {}: {e}",
            tmp_path.display(),
            final_path.display()
        )
    })?;
    Ok(())
}

fn wait_ipc_and_import(
    compiled: &mut CompiledModules,
    outputs: &OutputFilenames,
    ipc_socket: &Path,
    shard_dir: &Path,
) -> Result<(), String> {
    let mut stream = UnixStream::connect(ipc_socket)
        .map_err(|e| format!("failed to connect IPC socket {}: {e}", ipc_socket.display()))?;
    stream
        .write_all(b"WAITING\n")
        .and_then(|()| stream.flush())
        .map_err(|e| format!("failed to send WAITING to IPC barrier: {e}"))?;

    let mut reader = BufReader::new(&stream);
    let mut response = String::new();
    let n = reader
        .read_line(&mut response)
        .map_err(|e| format!("failed to read IPC barrier response: {e}"))?;
    if n == 0 {
        return Err("IPC barrier closed connection before sending READY/ABORT".to_string());
    }
    let trimmed = response.trim();
    if trimmed != "READY" {
        return Err(format!("IPC barrier rejected assembly: {trimmed}"));
    }

    let manifest_path = shard_dir.join(IMPORTED_MANIFEST_FILENAME);
    let manifest_contents = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("failed to read {}: {e}", manifest_path.display()))?;
    let imported = parse_imported_manifest(&manifest_contents)?;

    let expected: HashSet<String> = ALL_CGU_NAMES
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .clone()
        .unwrap_or_default()
        .into_iter()
        .collect();

    let mut seen: HashSet<String> = HashSet::with_capacity(compiled.modules.len() + imported.len());
    for m in &compiled.modules {
        if !seen.insert(m.name.clone()) {
            return Err(format!("duplicate local CGU name {:?}", m.name));
        }
    }
    for imp in &imported {
        if !seen.insert(imp.cgu_name.clone()) {
            return Err(format!(
                "duplicate CGU name {:?} across local/imported modules",
                imp.cgu_name
            ));
        }
    }

    if seen != expected {
        let mut missing: Vec<&str> = expected
            .difference(&seen)
            .map(String::as_str)
            .collect();
        let mut extra: Vec<&str> = seen
            .difference(&expected)
            .map(String::as_str)
            .collect();
        missing.sort_unstable();
        extra.sort_unstable();
        return Err(format!(
            "CGU set mismatch vs all_cgu_names: missing={missing:?}, extra={extra:?}"
        ));
    }

    for imp in imported {
        let obj_dest = outputs.temp_path_for_cgu(OutputType::Object, &imp.cgu_name);
        copy_file(&shard_dir.join(&imp.object_file), &obj_dest)?;

        let global_asm_object = if let Some(ref asm_file) = imp.global_asm_file {
            let asm_dest = outputs.temp_path_ext_for_cgu("asm.o", &imp.cgu_name);
            copy_file(&shard_dir.join(asm_file), &asm_dest)?;
            Some(asm_dest)
        } else {
            None
        };

        let dwarf_object = if let Some(ref dwo_file) = imp.dwarf_file {
            let dwo_dest = outputs.temp_path_dwo_for_cgu(&imp.cgu_name);
            copy_file(&shard_dir.join(dwo_file), &dwo_dest)?;
            Some(dwo_dest)
        } else {
            None
        };

        compiled.modules.push(CompiledModule {
            name: imp.cgu_name,
            kind: ModuleKind::Regular,
            object: Some(obj_dest),
            global_asm_object,
            dwarf_object,
            bytecode: None,
            assembly: None,
            llvm_ir: None,
        });
    }

    compiled.modules.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(())
}

fn handle_post_join_codegen_shard(compiled: &mut CompiledModules, sess: &Session) {
    let mode = match parse_mode() {
        Ok(Mode::Shard) => Mode::Shard,
        Ok(Mode::Passthrough | Mode::Assemble) => return,
        Err(msg) => fail_with_sentinel(sess.dcx(), &msg),
    };
    if matches!(mode, Mode::Shard) {
        let (shard_idx, shard_total) = match parse_shard() {
            Ok(v) => v,
            Err(msg) => fail_with_sentinel(sess.dcx(), &msg),
        };
        let shard_dir = match require_non_empty_env(ENV_CGU_SHARD_DIR) {
            Ok(d) => d,
            Err(msg) => fail_with_sentinel(sess.dcx(), &msg),
        };
        if let Err(msg) = export_shard(compiled, shard_idx, shard_total, &shard_dir) {
            fail_with_sentinel(sess.dcx(), &msg);
        }
    }
}

fn handle_assemble_import(
    compiled: &mut CompiledModules,
    sess: &Session,
    outputs: &OutputFilenames,
) {
    let ipc_socket = match require_non_empty_env(ENV_CGU_IPC_SOCKET) {
        Ok(p) => p,
        Err(msg) => fail_with_sentinel(sess.dcx(), &msg),
    };
    let shard_dir = match require_non_empty_env(ENV_CGU_SHARD_DIR) {
        Ok(d) => d,
        Err(msg) => fail_with_sentinel(sess.dcx(), &msg),
    };
    if let Err(msg) = wait_ipc_and_import(compiled, outputs, &ipc_socket, &shard_dir) {
        fail_with_sentinel(sess.dcx(), &msg);
    }
}

#[cfg(not(many_rusts_rustc_102_v2))]
fn handle_post_join_codegen(
    compiled: &mut CompiledModules,
    sess: &Session,
    outputs: &OutputFilenames,
) {
    let mode = match parse_mode() {
        Ok(Mode::Passthrough) => return,
        Ok(m) => m,
        Err(msg) => fail_with_sentinel(sess.dcx(), &msg),
    };

    match mode {
        Mode::Passthrough => {}
        Mode::Shard => handle_post_join_codegen_shard(compiled, sess),
        Mode::Assemble => handle_assemble_import(compiled, sess, outputs),
    }
}

impl CodegenBackend for ManyRustsCodegenBackend {
    fn name(&self) -> &'static str {
        self.inner.name()
    }

    #[cfg(not(many_rusts_rustc_102_v2))]
    fn init(&mut self, sess: &EarlySession) -> CodegenBackendInit {
        self.inner.init(sess)
    }

    #[cfg(many_rusts_rustc_102_v2)]
    fn init(&mut self, sess: &EarlySession) -> (CodegenBackendInit, TargetConfig) {
        self.inner.init(sess)
    }

    fn print(&self, req: &PrintRequest, out: &mut String, sess: &Session) {
        self.inner.print(req, out, sess)
    }

    #[cfg(not(many_rusts_rustc_102_v2))]
    fn target_config(&self, sess: &EarlySession) -> TargetConfig {
        self.inner.target_config(sess)
    }

    fn supported_crate_types(&self, sess: &Session) -> Vec<CrateType> {
        self.inner.supported_crate_types(sess)
    }

    fn print_passes(&self) {
        self.inner.print_passes()
    }

    fn print_version(&self) {
        self.inner.print_version()
    }

    fn has_zstd(&self) -> bool {
        self.inner.has_zstd()
    }

    fn has_mnemonic(&self, sess: &Session, mnemonic: &str) -> bool {
        self.inner.has_mnemonic(sess, mnemonic)
    }

    fn metadata_loader(&self) -> Box<MetadataLoaderDyn> {
        self.inner.metadata_loader()
    }

    fn target_cpu(&self, sess: &Session) -> String {
        self.inner.target_cpu(sess)
    }

    fn codegen_crate<'tcx>(&self, tcx: TyCtxt<'tcx>) -> Box<dyn Any> {
        self.inner.codegen_crate(tcx)
    }

    fn provide(&self, providers: &mut Providers) {
        self.inner.provide(providers);
        let orig = providers.queries.collect_and_partition_mono_items;
        let _ = ORIG_COLLECT.set(orig);
        providers.queries.collect_and_partition_mono_items = sharded_collect;
    }

    #[cfg(not(many_rusts_rustc_102))]
    fn join_codegen(
        &self,
        ongoing_codegen: Box<dyn Any>,
        sess: &Session,
        incr_comp_session: Option<&IncrCompSession>,
        outputs: &OutputFilenames,
        crate_info: &CrateInfo,
    ) -> (CompiledModules, WorkProductMap) {
        let (mut compiled, work_products) = self.inner.join_codegen(
            ongoing_codegen,
            sess,
            incr_comp_session,
            outputs,
            crate_info,
        );
        handle_post_join_codegen(&mut compiled, sess, outputs);
        (compiled, work_products)
    }

    #[cfg(all(many_rusts_rustc_102, not(many_rusts_rustc_102_v2)))]
    fn join_codegen(
        &self,
        ongoing_codegen: Box<dyn Any>,
        sess: &Session,
        incr_comp_session: Option<&mut IncrCompSession>,
        outputs: &OutputFilenames,
        crate_info: &CrateInfo,
    ) -> CompiledModules {
        let mut compiled = self.inner.join_codegen(
            ongoing_codegen,
            sess,
            incr_comp_session,
            outputs,
            crate_info,
        );
        handle_post_join_codegen(&mut compiled, sess, outputs);
        compiled
    }

    #[cfg(many_rusts_rustc_102_v2)]
    fn join_codegen(
        &self,
        ongoing_codegen: Box<dyn Any>,
        sess: &Session,
        incr_comp_session: Option<&mut IncrCompSession>,
        crate_info: &CrateInfo,
    ) -> CompiledModules {
        let mut compiled = self.inner.join_codegen(
            ongoing_codegen,
            sess,
            incr_comp_session,
            crate_info,
        );
        handle_post_join_codegen_shard(&mut compiled, sess);
        compiled
    }

    fn link(
        &self,
        sess: &Session,
        #[allow(unused_mut)] mut compiled_modules: CompiledModules,
        crate_info: CrateInfo,
        metadata: EncodedMetadata,
        outputs: &OutputFilenames,
    ) {
        match parse_mode() {
            Ok(Mode::Shard) => {}
            Ok(Mode::Passthrough) => {
                self.inner
                    .link(sess, compiled_modules, crate_info, metadata, outputs);
            }
            Ok(Mode::Assemble) => {
                #[cfg(many_rusts_rustc_102_v2)]
                handle_assemble_import(&mut compiled_modules, sess, outputs);
                self.inner
                    .link(sess, compiled_modules, crate_info, metadata, outputs);
            }
            Err(msg) => fail_with_sentinel(sess.dcx(), &msg),
        }
    }
}
