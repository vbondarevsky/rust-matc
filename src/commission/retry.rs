//! Evidence from the BLE phase only. UDP completion has not started yet.
pub use super::observe::Phase as BleSetupStep;
use super::response::{matches_reply, uint};
use crate::messages::{self, ProtocolMessageHeader as Header};
use crate::retransmit::RetrContext;
use anyhow::{ensure, Context, Result};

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

pub(super) async fn check_fabrics(ctx: &mut RetrContext<'_>, exchange: u16) -> Result<()> {
    // CommissionedFabrics is the global count, not the fabric-filtered list.
    let req = messages::im_read_request(0, super::CLUSTER_OPERATIONAL_CREDENTIALS, 3, exchange)?;
    ctx.send(&req).await?;
    let reply = ctx.get_next_message().await?;
    if !suppresses_response(&reply.protocol_header, &reply.payload, exchange)? {
        let flags = messages::im_status_flags_for(reply.protocol_header.exchange_flags);
        let status =
            messages::im_status_response(exchange, flags, reply.message_header.message_counter)?;
        ctx.send(&status).await?;
    }
    Ok(())
}

/// Require a single complete, unambiguous unsigned-zero report. The general
/// TLV decoder loses signedness and container types and tolerates extra fields.
pub fn verify_empty_fabrics(header: &Header, payload: &[u8], exchange: u16) -> Result<()> {
    suppresses_response(header, payload, exchange).map(|_| ())
}

fn suppresses_response(header: &Header, payload: &[u8], exchange: u16) -> Result<bool> {
    ensure!(
        matches_reply(header, exchange, Header::INTERACTION_OPCODE_REPORT_DATA),
        "unexpected fabrics reply"
    );
    empty_report(payload).context("unconfirmed empty fabric table")
}

// Return the validated report's SuppressResponse bit (absent means false).
fn empty_report(mut data: &[u8]) -> Option<bool> {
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
    let suppressed = if let [kind @ (0x28 | 0x29), 4, rest @ ..] = data {
        data = rest;
        *kind == 0x29
    } else {
        false
    };
    u8::try_from(uint(&mut data, 0xff)?).ok()?;
    (data == [0x18]).then_some(suppressed)
}
