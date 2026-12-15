//! Byte-level checks for commands with optional fields after an unconditional prefix.
use matc::clusters::codec::{ota_provider as ota, web_rtc_provider as rtc};

#[test]
fn query_image_omits_absent_fields_without_reordering_the_prefix() {
    let params = || ota::QueryImageParams {
        vendor_id: 0x1234,
        product_id: 0x5678,
        software_version: 0x01020304,
        protocols_supported: vec![ota::DownloadProtocol::Https],
        hardware_version: None,
        location: None,
        requestor_can_consent: None,
        metadata_for_provider: None,
    };
    let prefix = "25003412250178562602040302011524000218";
    assert_eq!(
        hex::encode(ota::encode_query_image(params()).unwrap()),
        prefix
    );
    let with_consent = ota::QueryImageParams {
        requestor_can_consent: Some(false),
        ..params()
    };
    assert_eq!(
        hex::encode(ota::encode_query_image(with_consent).unwrap()),
        format!("{prefix}2806")
    );
}

#[test]
fn solicit_offer_keeps_metadata_after_the_optional_policy() {
    let encode = |ice_transport_policy| {
        let params = rtc::SolicitOfferParams {
            stream_usage: 1,
            originating_endpoint_id: 0x2200,
            video_stream_id: None,
            audio_stream_id: None,
            ice_transport_policy,
            metadata_enabled: true,
            video_streams: None,
            audio_streams: None,
        };
        hex::encode(rtc::encode_solicit_offer(params).unwrap())
    };
    let prefix = "240001250100222502000025030000";
    assert_eq!(encode(None), format!("{prefix}2906"));
    assert_eq!(
        encode(Some("all".to_owned())),
        format!("{prefix}2c0503616c6c2906")
    );
}
