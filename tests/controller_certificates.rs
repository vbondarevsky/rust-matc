//! Public conversion and local controller identity, using only ephemeral keys.
use matc::cert_matter::{convert_x509_bytes_to_matter, validate_controller_certificates};
use matc::cert_x509::encode_x509;
use p256::SecretKey;
use x509_cert::{
    der::{asn1::OctetString, Decode, Encode},
    time::Time,
    Certificate,
};

fn secret() -> SecretKey {
    SecretKey::random(&mut rand::thread_rng())
}

fn issue(ca: &SecretKey, key: &SecretKey, root: bool) -> Certificate {
    let public = key.public_key().to_sec1_bytes();
    let node = if root { 1 } else { 202 };
    let der = encode_x509(&public, node, 101, 1, ca, root).unwrap();
    Certificate::from_der(&der).unwrap()
}

fn extension<'a>(cert: &'a mut Certificate, oid: &str) -> &'a mut x509_cert::ext::Extension {
    cert.tbs_certificate
        .extensions
        .as_mut()
        .unwrap()
        .iter_mut()
        .find(|e| e.extn_id.to_string() == oid)
        .unwrap()
}

fn invalid_extension(oid: &str, data: &[u8]) {
    let ca = secret();
    let mut cert = issue(&ca, &secret(), false);
    extension(&mut cert, oid).extn_value = OctetString::new(data).unwrap();
    let der = cert.to_der().unwrap();
    Certificate::from_der(&der).expect("well-formed outer certificate");
    let public = ca.public_key().to_sec1_bytes();
    assert!(
        convert_x509_bytes_to_matter(&der, &public).is_err(),
        "{oid}"
    );
}

#[test]
fn empty_basic_constraints_return_an_error() {
    invalid_extension("2.5.29.19", &[]);
}

#[test]
fn short_subject_key_identifier_returns_an_error() {
    invalid_extension("2.5.29.14", &[4]);
}

#[test]
fn malformed_extension_contents_are_not_silently_encoded() {
    for data in [&[4, 0][..], &[4, 1, 42], &[4, 20, 1], &[5, 0], &[4, 0, 0]] {
        invalid_extension("2.5.29.14", data);
    }
    invalid_extension("2.5.29.19", &[0x30, 1, 0xff]);
    invalid_extension("2.5.29.35", &[0x30, 1]);
    invalid_extension("2.5.29.15", &[]);
    invalid_extension("2.5.29.37", &[]);
}

#[test]
fn duplicate_extensions_are_not_first_wins() {
    let ca = secret();
    let cert = issue(&ca, &secret(), false);
    for ext in cert.tbs_certificate.extensions.as_ref().unwrap() {
        let mut duplicate = cert.clone();
        duplicate
            .tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .push(ext.clone());
        assert!(
            convert_x509_bytes_to_matter(
                &duplicate.to_der().unwrap(),
                &ca.public_key().to_sec1_bytes()
            )
            .is_err(),
            "duplicate {}",
            ext.extn_id
        );
    }
}

#[test]
fn validity_before_the_matter_epoch_returns_an_error() {
    let ca = secret();
    let mut cert = issue(&ca, &secret(), false);
    cert.tbs_certificate.validity.not_before = Time::from_der(b"\x17\x0d991231235959Z").unwrap();
    assert!(convert_x509_bytes_to_matter(
        &cert.to_der().unwrap(),
        &ca.public_key().to_sec1_bytes()
    )
    .is_err());
}

#[test]
fn out_of_range_validity_is_not_truncated() {
    let ca = secret();
    let mut cert = issue(&ca, &secret(), false);
    let public = ca.public_key().to_sec1_bytes();
    cert.tbs_certificate.validity.not_after = Time::from_der(b"\x18\x0f22000101000000Z").unwrap();
    assert!(convert_x509_bytes_to_matter(&cert.to_der().unwrap(), &public).is_err());
    cert.tbs_certificate.validity.not_after = Time::INFINITY;
    let matter = convert_x509_bytes_to_matter(&cert.to_der().unwrap(), &public).unwrap();
    assert_eq!(
        matc::tlv::decode_tlv(&matter).unwrap().get_int(&[5]),
        Some(0)
    );
}

#[test]
fn the_controller_must_be_signed_by_the_local_root() {
    let ca = secret();
    let node = secret();
    let root = issue(&ca, &ca, true).to_der().unwrap();
    let noc = issue(&ca, &node, false);
    let valid = noc.to_der().unwrap();
    validate_controller_certificates(&root, &valid).unwrap();

    // Same subject IDs and controller public key, but another signing key.
    let other = issue(&secret(), &node, false);
    assert!(validate_controller_certificates(&root, &other.to_der().unwrap()).is_err());
    // Retain even the original issuer fields and AKI. Checking those alone is insufficient.
    let mut bad = noc.clone();
    bad.signature = other.signature;
    assert!(validate_controller_certificates(&root, &bad.to_der().unwrap()).is_err());

    let mut bad_root = Certificate::from_der(&root).unwrap();
    bad_root.signature = noc.signature.clone();
    assert!(validate_controller_certificates(&bad_root.to_der().unwrap(), &valid).is_err());
    assert!(validate_controller_certificates(&valid, &root).is_err());
    assert!(validate_controller_certificates(&root, &root).is_err());
}

fn resign(cert: &mut Certificate, ca: &SecretKey) {
    use ecdsa::signature::Verifier;

    let tbs = cert.tbs_certificate.to_der().unwrap();
    let signer = ecdsa::SigningKey::from(ca);
    let (sig, _) = signer.sign_recoverable(&tbs).unwrap();
    signer.verifying_key().verify(&tbs, &sig).unwrap();
    cert.signature = x509_cert::der::asn1::BitString::from_bytes(sig.to_der().as_bytes()).unwrap();
}

fn reject_lossy_conversion(change: impl Fn(&mut Certificate)) {
    let ca = secret();
    let public = ca.public_key().to_sec1_bytes();
    for root in [false, true] {
        let mut rcac = issue(&ca, &ca, true);
        let mut noc = issue(&ca, &secret(), false);
        let cert = if root { &mut rcac } else { &mut noc };
        change(cert);
        resign(cert, &ca);

        // A valid signature and successful conversion alone are insufficient.
        convert_x509_bytes_to_matter(&cert.to_der().unwrap(), &public).unwrap();
        assert!(
            validate_controller_certificates(&rcac.to_der().unwrap(), &noc.to_der().unwrap())
                .is_err(),
            "accepted a lossy conversion (root={root})"
        );
    }
}

#[test]
fn local_signatures_must_not_gain_an_authority_key_identifier() {
    reject_lossy_conversion(|cert| {
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .retain(|ext| ext.extn_id.to_string() != "2.5.29.35");
    });
}

#[test]
fn local_signatures_must_preserve_basic_constraints_criticality() {
    reject_lossy_conversion(|cert| {
        extension(cert, "2.5.29.19").critical = false;
    });
}

#[test]
fn local_signatures_must_preserve_extension_order() {
    reject_lossy_conversion(|cert| {
        cert.tbs_certificate.extensions.as_mut().unwrap().swap(0, 1);
    });
}

#[test]
fn valid_signatures_do_not_excuse_bad_extensions() {
    let ca = secret();
    for root in [false, true] {
        let mut rcac = issue(&ca, &ca, true);
        let mut noc = issue(&ca, &secret(), false);
        let damaged = if root { &mut rcac } else { &mut noc };
        extension(damaged, "2.5.29.14").extn_value = OctetString::new([4]).unwrap();
        resign(damaged, &ca);
        let bad = damaged.to_der().unwrap();
        assert!(convert_x509_bytes_to_matter(&bad, &ca.public_key().to_sec1_bytes()).is_err());
        assert!(
            validate_controller_certificates(&rcac.to_der().unwrap(), &noc.to_der().unwrap())
                .is_err()
        );
    }
}

#[test]
fn original_tbs_and_matching_signature_algorithms_are_required() {
    let ca = secret();
    let root = issue(&ca, &ca, true).to_der().unwrap();
    let mut noc = issue(&ca, &secret(), false);
    let original = noc.clone();
    noc.tbs_certificate.serial_number = 101u32.into();
    assert!(validate_controller_certificates(&root, &noc.to_der().unwrap()).is_err());
    noc = original;
    noc.signature_algorithm.oid = const_oid::ObjectIdentifier::new_unwrap("1.2.840.10045.4.3.3");
    assert!(validate_controller_certificates(&root, &noc.to_der().unwrap()).is_err());
    noc.tbs_certificate.signature = noc.signature_algorithm.clone();
    assert!(
        convert_x509_bytes_to_matter(&noc.to_der().unwrap(), &ca.public_key().to_sec1_bytes())
            .is_err()
    );
}

#[test]
fn required_extensions_cannot_be_omitted() {
    let ca = secret();
    let public = ca.public_key().to_sec1_bytes();
    for oid in ["2.5.29.19", "2.5.29.15", "2.5.29.14"] {
        let mut cert = issue(&ca, &secret(), false);
        cert.tbs_certificate
            .extensions
            .as_mut()
            .unwrap()
            .retain(|e| e.extn_id.to_string() != oid);
        assert!(
            convert_x509_bytes_to_matter(&cert.to_der().unwrap(), &public).is_err(),
            "{oid}"
        );
    }
}

#[test]
fn a_path_length_is_not_the_ca_flag() {
    let ca = secret();
    let public = ca.public_key().to_sec1_bytes();
    let mut root = issue(&ca, &ca, true);
    extension(&mut root, "2.5.29.19").extn_value =
        OctetString::new([0x30, 6, 1, 1, 0xff, 2, 1, 0]).unwrap();
    let matter = convert_x509_bytes_to_matter(&root.to_der().unwrap(), &public).unwrap();
    let cert = matc::tlv::decode_tlv(&matter).unwrap();
    assert_eq!(cert.get_bool(&[10, 1, 1]), Some(true));
    assert_eq!(cert.get_int(&[10, 1, 2]), Some(0));
    invalid_extension("2.5.29.19", &[0x30, 3, 2, 1, 0]);
}
