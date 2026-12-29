//! Report only fixed step names and outcomes, never request bodies or error chains.
use std::future::Future;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    ReadFabrics,
    ArmFailSafe,
    RequestCsr,
    AddRoot,
    AddNoc,
    AddWifi,
    ConnectNetwork,
}

impl Phase {
    fn mark(self, event: &'static str) {
        log::info!(target: "matc_observe", "matter_step {self:?} {event}");
    }

    pub(super) async fn run<T>(
        self,
        operation: impl Future<Output = anyhow::Result<T>>,
    ) -> anyhow::Result<T> {
        self.mark("begin");
        let result = operation.await;
        self.mark(match &result {
            Ok(_) => "ok",
            Err(error) if error.is::<tokio::time::error::Elapsed>() => "timeout",
            Err(_) => "failed",
        });
        result.map_err(|error| {
            if error.is::<super::retry::BleSetupFailure>() {
                error
            } else {
                error.context(super::retry::BleSetupFailure::Other(self))
            }
        })
    }

    pub(super) fn queued(self) {
        self.mark("queued");
    }

    pub(super) fn response(self, status: Option<u64>) {
        self.mark(match (self, status) {
            (_, None) => "status_missing",
            (_, Some(0)) => "accepted",
            (Self::ConnectNetwork, Some(5)) => "network_missing",
            (Self::ConnectNetwork, Some(7)) => "auth_rejected",
            (Self::ConnectNetwork, Some(8)) => "unsupported_security",
            (_, Some(_)) => "rejected",
        });
    }
}
