pub mod init;
pub mod worker;

pub const GUEST_INIT_BIN_NAME: &str = "shardc-guest-init";
pub const INTERNAL_GUEST_INIT_SUBCOMMAND: &str = "__internal-guest-init";
pub const INTERNAL_GUEST_WORKER_SUBCOMMAND: &str = "__internal-guest-worker";

pub use init::{
    GuestInitConfig, GuestInitOps, SpawnedGuestWorker, run_guest_init_cli, run_guest_init_server,
};
pub use worker::{GuestWorkerConfig, run_guest_worker_server, run_internal_guest_worker_cli};
