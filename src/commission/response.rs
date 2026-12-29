//! Strict wire checks for the fixed, single-result commissioning exchanges.
//! The general TLV decoder discards signedness and container boundaries.
use crate::messages::ProtocolMessageHeader as Header;

pub(super) fn matches_reply(header: &Header, exchange: u16, opcode: u8) -> bool {
    header.exchange_id == exchange
        && header.exchange_flags & Header::FLAG_INITIATOR == 0
        && header.protocol_id == Header::PROTOCOL_ID_INTERACTION
        && header.opcode == opcode
}

fn read_le(data: &mut &[u8], width: usize) -> Option<u64> {
    let mut bytes = [0; 8];
    bytes[..width].copy_from_slice(data.get(..width)?);
    *data = data.get(width..)?;
    Some(u64::from_le_bytes(bytes))
}

pub(super) fn uint(data: &mut &[u8], tag: u8) -> Option<u64> {
    let [kind @ 0x24..=0x27, t, rest @ ..] = *data else {
        return None;
    };
    if *t != tag {
        return None;
    }
    *data = rest;
    read_le(data, 1 << (kind - 0x24))
}

fn byte(data: &mut &[u8], tag: u8) -> Option<u8> {
    u8::try_from(uint(data, tag)?).ok()
}

fn finish(mut data: &[u8]) -> Option<()> {
    byte(&mut data, 0xff)?; // InteractionModelRevision
    (data == [0x18]).then_some(())
}

pub(super) fn im_status(data: &[u8]) -> Option<u8> {
    let mut data = data.strip_prefix(&[0x15])?;
    let status = byte(&mut data, 0)?;
    finish(data)?;
    Some(status)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) enum Response {
    Network(Option<u8>),
    CommandStatus(u8, Option<u8>),
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Request {
    AddWifi,
    Connect,
}

// Validate response fields without retaining any device-supplied text.
fn network_fields(data: &mut &[u8], request: Request) -> Option<Response> {
    let status = if data.starts_with(&[0x18]) || data.get(1) != Some(&0) {
        None
    } else {
        Some(byte(data, 0)?)
    };
    if let [kind @ 0x2c..=0x2f, 1, rest @ ..] = *data {
        *data = rest;
        let size = usize::try_from(read_le(data, 1 << (kind - 0x2c))?).ok()?;
        std::str::from_utf8(data.get(..size)?).ok()?;
        *data = data.get(size..)?;
    }
    match request {
        Request::AddWifi => {
            // NetworkIndex is required on success and must be below MaxNetworks.
            // Without reading that uint8 attribute, only 255 is always impossible.
            let needs_index = status == Some(0) || !data.starts_with(&[0x18]);
            if needs_index && byte(data, 2)? == u8::MAX {
                return None;
            }
        }
        // ErrorValue is mandatory even on rejection; null is an explicit value.
        Request::Connect => match *data {
            [0x34, 2, rest @ ..] => *data = rest, // nullable ErrorValue
            [kind @ 0x20..=0x23, 2, rest @ ..] => {
                let width = 1 << (kind - 0x20);
                *data = rest;
                let raw = read_le(data, width)?;
                if width == 8 {
                    i32::try_from(raw as i64).ok()?;
                }
            }
            _ => return None,
        },
    }
    Some(Response::Network(status))
}

pub(super) fn invoke(payload: &[u8], request: Request) -> Option<Response> {
    let mut data = payload.strip_prefix(&[0x15])?;
    // SuppressResponse
    if let [0x28 | 0x29, 0, rest @ ..] = data {
        data = rest;
    }
    // InvokeResponses[0] -> CommandDataIB or CommandStatusIB -> CommandPathIB
    let [0x36, 1, 0x15, 0x35, variant, 0x37, 0, rest @ ..] = data else {
        return None;
    };
    data = rest;
    let command = match (request, variant) {
        (Request::AddWifi, 0) => 5, // NetworkConfigResponse
        (Request::Connect, 0) => 7, // ConnectNetworkResponse
        (Request::AddWifi, 1) => super::CMD_NETWORK_ADD_OR_UPDATE_WIFI,
        _ => return None,
    };
    if uint(&mut data, 0)? != 0
        || uint(&mut data, 1)? != u64::from(super::CLUSTER_NETWORK_COMMISSIONING)
        || uint(&mut data, 2)? != u64::from(command)
    {
        return None;
    }
    data = data.strip_prefix(&[0x18, 0x35, 1])?;
    let response = if *variant == 0 {
        network_fields(&mut data, request)?
    } else {
        let im = byte(&mut data, 0)?;
        let cluster = if data.starts_with(&[0x18]) {
            None
        } else {
            Some(byte(&mut data, 1)?)
        };
        Response::CommandStatus(im, cluster)
    };
    // End fields, variant, IB and array. No second result, no continuation.
    data = data.strip_prefix(&[0x18; 4])?;
    data = data.strip_prefix(&[0x28, 2]).unwrap_or(data);
    finish(data)?;
    Some(response)
}
