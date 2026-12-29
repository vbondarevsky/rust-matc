//! One system BLE AddOrUpdateWiFiNetwork response. Retain neither the frame
//! nor optional DebugText. A successful IM status is NOT a network success.
use super::observe::Phase;
use super::retry::BleSetupFailure as Evidence;
use crate::messages::ProtocolMessageHeader as Header;
use crate::tlv::{TlvItem, TlvItemValue};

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

// Do not accept the first of several competing status or path fields.
fn field(item: &TlvItem, tag: u8) -> Option<&TlvItem> {
    let TlvItemValue::List(items) = &item.value else {
        return None;
    };
    let mut fields = items.iter().filter(|v| v.tag == tag);
    let value = fields.next()?;
    fields.next().is_none().then_some(value)
}

fn number(item: &TlvItem, tag: u8) -> Option<u64> {
    field(item, tag)?.get_int(&[])
}

fn status(item: &TlvItem, tag: u8) -> Option<u8> {
    u8::try_from(number(item, tag)?).ok()
}

impl AddWifiReply {
    pub fn inspect(header: &Header, body: &TlvItem, exchange: u16) -> Self {
        let mut reply = Self {
            kind: Kind::Other,
            same_exchange: header.exchange_id == exchange,
            matches_path: false,
            im: None,
            cluster: None,
            network: None,
        };
        // Inspect only the closed fields of IM responses; never decode an
        // unrelated protocol as a status. Correlation is checked separately.
        if header.protocol_id != Header::PROTOCOL_ID_INTERACTION
            || header.exchange_flags & Header::FLAG_INITIATOR != 0
        {
            return reply;
        }
        if header.opcode == Header::INTERACTION_OPCODE_STATUS_RESP {
            reply.kind = Kind::Status;
            reply.im = status(body, 0);
            return reply;
        }
        if header.opcode != Header::INTERACTION_OPCODE_INVOKE_RESP {
            return reply;
        }
        reply.kind = Kind::Invalid;
        let Some(TlvItem {
            value: TlvItemValue::List(responses),
            ..
        }) = field(body, 1)
        else {
            return reply;
        };
        let [ib] = responses.as_slice() else {
            return reply;
        };
        let TlvItemValue::List(variants) = &ib.value else {
            return reply;
        };
        let [entry] = variants.as_slice() else {
            return reply;
        };
        let expected = match entry.tag {
            0 => {
                reply.kind = Kind::Network;
                if let Some(fields) = field(entry, 1) {
                    reply.network = status(fields, 0);
                }
                5 // NetworkConfigResponse
            }
            1 => {
                reply.kind = Kind::CommandStatus;
                if let Some(fields) = field(entry, 1) {
                    reply.im = status(fields, 0);
                    reply.cluster = status(fields, 1);
                }
                u64::from(super::CMD_NETWORK_ADD_OR_UPDATE_WIFI)
            }
            _ => return reply,
        };
        reply.matches_path = field(entry, 0).is_some_and(|path| {
            number(path, 0) == Some(0)
                && number(path, 1) == Some(u64::from(super::CLUSTER_NETWORK_COMMISSIONING))
                && number(path, 2) == Some(expected)
        });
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
