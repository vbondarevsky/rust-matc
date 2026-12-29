//! One system BLE AddOrUpdateWiFiNetwork response. Retain neither the frame
//! nor optional DebugText. A successful IM status is NOT a network success.
use super::observe::Phase;
use super::response::{self, matches_reply, Request, Response};
use super::retry::BleSetupFailure as Evidence;
use crate::messages::ProtocolMessageHeader as Header;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Kind {
    Network,
    CommandStatus,
    Status,
    Invalid,
    Other,
}

#[derive(Debug, Clone, Copy)]
pub struct AddWifiReply {
    kind: Kind,
    same_exchange: bool,
    matches_path: bool,
    im: Option<u8>,
    cluster: Option<u8>,
    network: Option<u8>,
}

/// Wi-Fi and Thread both require a complete ConnectNetworkResponse.
/// Protocol success or a reply for the preceding Add is not sufficient.
pub(super) fn require_connected(
    header: &Header,
    payload: &[u8],
    exchange: u16,
) -> anyhow::Result<()> {
    let step = Phase::ConnectNetwork;
    let status = if matches_reply(header, exchange, Header::INTERACTION_OPCODE_INVOKE_RESP) {
        match response::invoke(payload, Request::Connect) {
            Some(Response::Network(code)) => code,
            _ => None,
        }
    } else {
        None
    };
    step.response(status.map(u64::from));
    let reason = match status {
        Some(0) => return Ok(()),
        Some(n @ 1..=12) => Evidence::Rejected(step, n),
        _ => Evidence::Other(step),
    };
    Err(anyhow::anyhow!("network connection not confirmed").context(reason))
}

impl AddWifiReply {
    /// Inspect the original message payload, before any lossy TLV conversion.
    pub fn inspect(header: &Header, payload: &[u8], exchange: u16) -> Self {
        let mut reply = Self {
            kind: Kind::Other,
            same_exchange: header.exchange_id == exchange,
            matches_path: false,
            im: None,
            cluster: None,
            network: None,
        };
        if matches_reply(header, exchange, Header::INTERACTION_OPCODE_STATUS_RESP) {
            reply.im = response::im_status(payload);
            reply.kind = Kind::Status;
        } else if matches_reply(header, exchange, Header::INTERACTION_OPCODE_INVOKE_RESP) {
            reply.matches_path = true;
            match response::invoke(payload, Request::AddWifi) {
                Some(Response::Network(status)) => {
                    reply.kind = Kind::Network;
                    reply.network = status;
                }
                Some(Response::CommandStatus(im, cluster)) => {
                    reply.kind = Kind::CommandStatus;
                    reply.im = Some(im);
                    reply.cluster = cluster;
                }
                None => {
                    reply.kind = Kind::Invalid;
                    reply.matches_path = false;
                }
            }
        }
        reply
    }

    pub(super) fn observe(&self) {
        let code = |v: Option<u8>| v.map_or_else(|| "-".to_owned(), |v| v.to_string());
        log::info!(target: "matc_observe", "wifi_reply {:?} {} {} {} {} {}",
            self.kind, self.same_exchange, self.matches_path, code(self.im), code(self.cluster), code(self.network));
        if self.same_exchange && self.matches_path && self.kind == Kind::Network {
            Phase::AddWifi.response(self.network.map(u64::from));
        }
    }

    pub fn require_accepted(self) -> anyhow::Result<()> {
        let reason = match self {
            Self {
                same_exchange: false,
                ..
            } => Evidence::Other(Phase::AddWifi),
            Self {
                kind: Kind::Status,
                im: Some(_),
                ..
            } => Evidence::WifiNotConfirmed,
            Self {
                matches_path: false,
                ..
            } => Evidence::Other(Phase::AddWifi),
            Self {
                kind: Kind::Network,
                network: Some(0),
                ..
            } => return Ok(()),
            Self {
                kind: Kind::Network,
                network: Some(n @ 1..=12),
                ..
            } => Evidence::Rejected(Phase::AddWifi, n),
            Self {
                kind: Kind::Network | Kind::CommandStatus,
                ..
            } => Evidence::WifiNotConfirmed,
            _ => Evidence::Other(Phase::AddWifi),
        };
        Err(anyhow::anyhow!("Wi-Fi configuration not confirmed").context(reason))
    }
}
