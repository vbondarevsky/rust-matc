//! Evidence from the BLE phase only. UDP completion has not started yet.
pub use super::observe::Phase as BleSetupStep;
use crate::messages::{self, ProtocolMessageHeader as Header};
use crate::retransmit::RetrContext;
use anyhow::{ensure, Result};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BleSetupFailure {
    /// Matched reply to the Wi-Fi configuration request, without a usable
    /// NetworkConfigResponse. No ConnectNetwork or Complete has been sent.
    WifiNotConfirmed,
    ResponseTimeout(BleSetupStep),
    Rejected(BleSetupStep, u8),
    Other(BleSetupStep),
}

impl std::fmt::Display for BleSetupFailure {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "BLE setup: {self:?}")
    }
}

pub(super) fn response_error(e: anyhow::Error, step: BleSetupStep) -> anyhow::Error {
    // Only the receive after a successful send, never a send or outer deadline.
    if e.is::<tokio::time::error::Elapsed>() {
        e.context(BleSetupFailure::ResponseTimeout(step))
    } else {
        e
    }
}

fn matches_reply(header: &Header, exchange: u16, opcode: u8) -> bool {
    header.exchange_id == exchange
        && header.exchange_flags & Header::FLAG_INITIATOR == 0
        && header.protocol_id == Header::PROTOCOL_ID_INTERACTION
        && header.opcode == opcode
}

pub(super) fn rejected(
    msg: &messages::Message,
    exchange: u16,
    step: BleSetupStep,
    status: u64,
) -> anyhow::Error {
    let command = if step == BleSetupStep::AddWifi { 5 } else { 7 };
    let path = |field| msg.tlv.get_int(&[1, 0, 0, 0, field]);
    let reason = if matches_reply(
        &msg.protocol_header,
        exchange,
        Header::INTERACTION_OPCODE_INVOKE_RESP,
    ) && path(0) == Some(0)
        && path(1) == Some(0x31)
        && path(2) == Some(command)
        && (1..=12).contains(&status)
    {
        BleSetupFailure::Rejected(step, status as u8)
    } else {
        BleSetupFailure::Other(step)
    };
    anyhow::anyhow!("network configuration rejected").context(reason)
}

pub(super) async fn check_fabrics(ctx: &mut RetrContext<'_>, exchange: u16) -> Result<()> {
    // CommissionedFabrics is the global count, not the fabric-filtered list.
    let req = messages::im_read_request(0, super::CLUSTER_OPERATIONAL_CREDENTIALS, 3, exchange)?;
    ctx.send(&req).await?;
    let reply = ctx.get_next_message().await?;
    verify_empty_fabrics(&reply.protocol_header, &reply.payload, exchange)
}

/// Require a single complete, unambiguous unsigned-zero report. The general
/// TLV decoder loses signedness and container types and tolerates extra fields.
pub fn verify_empty_fabrics(header: &Header, payload: &[u8], exchange: u16) -> Result<()> {
    ensure!(
        matches_reply(header, exchange, Header::INTERACTION_OPCODE_REPORT_DATA),
        "unexpected fabrics reply"
    );
    ensure!(
        empty_report(payload).is_some(),
        "unconfirmed empty fabric table"
    );
    Ok(())
}

fn empty_report(mut data: &[u8]) -> Option<()> {
    // Read one context-tagged unsigned integer, without truncating wide values.
    fn uint(data: &mut &[u8], tag: u8) -> Option<u64> {
        let [kind @ 0x24..=0x27, t, rest @ ..] = *data else {
            return None;
        };
        if *t != tag {
            return None;
        }
        let len = 1 << (kind - 0x24);
        let mut bytes = [0; 8];
        bytes[..len].copy_from_slice(rest.get(..len)?);
        *data = rest.get(len..)?;
        Some(u64::from_le_bytes(bytes))
    }
    // ReportData -> AttributeReports[0] -> AttributeDataIB.
    data = data.strip_prefix(&[0x15, 0x36, 1, 0x15, 0x35, 1])?;
    if data.get(1) == Some(&0) {
        u32::try_from(uint(&mut data, 0)?).ok()?;
    }
    data = data.strip_prefix(&[0x37, 1])?;
    if uint(&mut data, 2)? != 0 || uint(&mut data, 3)? != 0x3e || uint(&mut data, 4)? != 3 {
        return None;
    }
    data = data.strip_prefix(&[0x18])?;
    if uint(&mut data, 2)? != 0 {
        return None;
    }
    data = data.strip_prefix(&[0x18, 0x18, 0x18])?;
    data = data.strip_prefix(&[0x28, 3]).unwrap_or(data); // no more chunks
    if let [0x28 | 0x29, 4, rest @ ..] = data {
        data = rest;
    }
    u8::try_from(uint(&mut data, 0xff)?).ok()?;
    (data == [0x18]).then_some(())
}
