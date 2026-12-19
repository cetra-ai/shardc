use super::types::{ObservedCommand, ObservedRun, ObserverConfig, ObserverSupportStatus};

pub(crate) fn probe_observer_support() -> ObserverSupportStatus {
    ObserverSupportStatus::Unavailable("not yet wired".to_string())
}

pub(crate) fn run_observed(
    config: &ObserverConfig,
    cmd: &ObservedCommand,
) -> anyhow::Result<ObservedRun> {
    let _ = (config, cmd);
    Err(anyhow::anyhow!("observer supervisor not yet wired"))
}
