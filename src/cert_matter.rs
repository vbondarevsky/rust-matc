//! Handling of certificates in Matter format

use anyhow::{ensure, Context, Result};
use const_oid::db::rfc5912::{ECDSA_WITH_SHA_256, ID_EC_PUBLIC_KEY, SECP_256_R_1};
use ecdsa::signature::Verifier;
use p256::NistP256;
use x509_cert::{
    der::{AnyRef, Decode, DecodePem, Reader, SliceReader},
    ext::pkix::{
        AuthorityKeyIdentifier, BasicConstraints, ExtendedKeyUsage, KeyUsage, SubjectKeyIdentifier,
    },
    time::Time,
    Certificate,
};

use crate::{
    tlv::{self, TlvBuffer},
    util::cryptoutil,
};

fn decode_dn_value(dn: &x509_cert::der::Any) -> Result<u64> {
    let valstr = dn.decode_as::<String>()?;
    Ok(u64::from_str_radix(&valstr, 16)?)
}

fn dn_to_matter(dn: &x509_cert::name::RdnSequence, tlv: &mut TlvBuffer) -> Result<()> {
    for extra in &dn.0 {
        for e2 in extra.0.as_slice() {
            if e2.oid == const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.1") {
                tlv.write_uint64(17, decode_dn_value(&e2.value)?)?;
            }
            if e2.oid == const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.4") {
                tlv.write_uint64(20, decode_dn_value(&e2.value)?)?;
            }
            if e2.oid == const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.5") {
                tlv.write_uint64(21, decode_dn_value(&e2.value)?)?;
            }
        }
    }
    Ok(())
}

pub fn get_subject_node_id_from_x509(fname: &str) -> Result<u64> {
    let cert_file = std::fs::read_to_string(fname)?;
    let cert = x509_cert::Certificate::from_pem(cert_file)?;
    for extra in cert.tbs_certificate.subject.0 {
        for e2 in extra.0.as_slice() {
            if e2.oid == const_oid::ObjectIdentifier::new_unwrap("1.3.6.1.4.1.37244.1.1") {
                return decode_dn_value(&e2.value);
            }
        }
    }
    Err(anyhow::anyhow!("matter subject/node not found in x509"))
}

/// Convert certificate in PEM file to matter format
/// PEM file must contain x509 certificate compatible with matter
pub fn convert_x509_to_matter(fname: &str, ca_pubkey: &[u8]) -> Result<Vec<u8>> {
    let x509_raw = cryptoutil::read_data_from_pem(fname)?;
    convert_x509_bytes_to_matter(&x509_raw, ca_pubkey)
}

/// Convert certificate from X509/DER array of bytes to matter format
/// x509 certificate must be compatible with matter
pub fn convert_x509_bytes_to_matter(bytes: &[u8], ca_pubkey: &[u8]) -> Result<Vec<u8>> {
    let cert = Certificate::from_der(bytes)?;
    convert_x509_to_matter_int(&cert, ca_pubkey, &signature(&cert)?)
}

/// Validate a local FileCertManager root and its directly issued controller NOC.
///
/// Checks both signatures against the root and requires the signed DER of each
/// certificate to survive a round trip through Matter TLV byte for byte. This
/// supports the local [`crate::cert_x509::encode_x509`] profile only. The caller
/// must independently bind the root, keys and subject IDs to its stored identity.
/// This is not peer authentication or a validity clock.
pub fn validate_controller_certificates(ca_der: &[u8], noc_der: &[u8]) -> Result<()> {
    let ca = Certificate::from_der(ca_der)?;
    let noc = Certificate::from_der(noc_der)?;
    let public = subject_key(&ca)?;
    let verifier = ecdsa::VerifyingKey::from(p256::PublicKey::from_sec1_bytes(public)?);
    for (cert, bytes, root) in [(&ca, ca_der, true), (&noc, noc_der, false)] {
        ensure!(
            cert.tbs_certificate.issuer == ca.tbs_certificate.subject
                && constraints(cert)?.ca == root,
            "unexpected local certificate issuer or role"
        );
        // Verify the exact DER TBSCertificate that was signed, not a
        // reconstruction from the subset of fields represented in Matter.
        let outer = AnyRef::from_der(bytes)?;
        let tbs = SliceReader::new(outer.value())?.tlv_bytes()?;
        let sig = signature(cert)?;
        verifier
            .verify(tbs, &sig)
            .context("invalid local certificate signature")?;
        // Matter carries the original signature, but not every X.509 field.
        let matter = convert_x509_to_matter_int(cert, public, &sig)?;
        let reconstructed = crate::cert_x509::matter_cert_to_x509_tbs(&matter)?;
        ensure!(
            reconstructed.as_slice() == tbs,
            "Matter conversion changed the signed local certificate data"
        );
    }
    Ok(())
}

fn signature(cert: &Certificate) -> Result<ecdsa::Signature<NistP256>> {
    ensure!(
        cert.signature_algorithm == cert.tbs_certificate.signature
            && cert.signature_algorithm.oid == ECDSA_WITH_SHA_256
            && cert.signature_algorithm.parameters.is_none(),
        "expected ECDSA with SHA-256"
    );
    let bytes = cert
        .signature
        .as_bytes()
        .context("invalid signature bit string")?;
    Ok(ecdsa::Signature::from_der(bytes)?)
}

fn subject_key(cert: &Certificate) -> Result<&[u8]> {
    let spki = &cert.tbs_certificate.subject_public_key_info;
    ensure!(
        spki.algorithm.oid == ID_EC_PUBLIC_KEY
            && spki
                .algorithm
                .parameters
                .as_ref()
                .context("missing curve")?
                .decode_as::<const_oid::ObjectIdentifier>()?
                == SECP_256_R_1,
        "expected an EC P-256 subject public key"
    );
    let key = spki
        .subject_public_key
        .as_bytes()
        .context("invalid public key bit string")?;
    ensure!(
        key.len() == 65 && key.first() == Some(&4),
        "expected an uncompressed P-256 key"
    );
    p256::PublicKey::from_sec1_bytes(key)?;
    Ok(key)
}

fn constraints(cert: &Certificate) -> Result<BasicConstraints> {
    let (_, basic) = cert
        .tbs_certificate
        .get::<BasicConstraints>()?
        .context("missing BasicConstraints")?;
    Ok(basic)
}

fn matter_seconds(time: Time) -> Result<u32> {
    let seconds = time
        .to_unix_duration()
        .as_secs()
        .checked_sub(946_684_800)
        .context("certificate date before Matter epoch")?;
    u32::try_from(seconds).context("certificate date outside Matter range")
}

fn convert_x509_to_matter_int(
    cert: &Certificate,
    ca_pubkey: &[u8],
    sig: &ecdsa::Signature<NistP256>,
) -> Result<Vec<u8>> {
    let mut enc = tlv::TlvBuffer::new();
    enc.write_anon_struct()?;
    enc.write_octetstring(1, cert.tbs_certificate.serial_number.as_bytes())?;
    enc.write_uint8(2, 1)?; //signature algorithm

    enc.write_list(3)?; // issuer
    dn_to_matter(&cert.tbs_certificate.issuer, &mut enc)?;
    enc.write_struct_end()?;

    let validity = &cert.tbs_certificate.validity;
    enc.write_uint32(4, matter_seconds(validity.not_before)?)?;
    // Matter reserves NotAfter = 0 for an unbounded expiration date.
    let expiry = if validity.not_after == Time::INFINITY {
        0
    } else {
        let seconds = matter_seconds(validity.not_after)?;
        ensure!(
            seconds != 0,
            "ambiguous certificate expiration at Matter epoch"
        );
        seconds
    };
    enc.write_uint32(5, expiry)?;

    enc.write_list(6)?; // subject
    dn_to_matter(&cert.tbs_certificate.subject, &mut enc)?;
    enc.write_struct_end()?;

    enc.write_uint8(7, 1)?;
    enc.write_uint8(8, 1)?;

    let tbs = &cert.tbs_certificate;
    enc.write_octetstring(9, subject_key(cert)?)?;

    // TbsCertificate::get decodes the inner DER and rejects duplicate OIDs.
    enc.write_list(10)?;
    enc.write_struct(1)?;
    let basic = constraints(cert)?;
    enc.write_bool(1, basic.ca)?;
    if let Some(limit) = basic.path_len_constraint {
        ensure!(basic.ca, "unexpected path length on a non-CA certificate");
        enc.write_uint8(2, limit)?;
    }
    enc.write_struct_end()?;

    let (_, usage) = tbs.get::<KeyUsage>()?.context("missing KeyUsage")?;
    enc.write_uint8(
        2,
        u8::try_from(usage.0.bits()).context("unsupported KeyUsage")?,
    )?;
    if let Some((_, extu)) = tbs.get::<ExtendedKeyUsage>()? {
        enc.write_array(3)?;
        for u in extu.0 {
            match u.to_string().as_str() {
                "1.3.6.1.5.5.7.3.1" => {
                    enc.write_uint8_notag(1)?;
                } // server-auth
                "1.3.6.1.5.5.7.3.2" => {
                    enc.write_uint8_notag(2)?;
                } // client-auth
                _ => {
                    return Err(anyhow::anyhow!(
                        "unsupported oid in extendedKeyUsage {:?}",
                        u.to_string()
                    ))
                }
            };
        }
        enc.write_struct_end()?;
    }

    let (_, ski) = tbs
        .get::<SubjectKeyIdentifier>()?
        .context("missing SubjectKeyIdentifier")?;
    let ski = ski.0.as_bytes();
    ensure!(ski.len() == 20, "invalid SubjectKeyIdentifier length");
    enc.write_octetstring(4, ski)?;

    let issuer_id = cryptoutil::sha1_enc(ca_pubkey);
    if let Some((_, aki)) = tbs.get::<AuthorityKeyIdentifier>()? {
        let id = aki
            .key_identifier
            .context("missing authority key identifier")?;
        ensure!(
            id.as_bytes() == issuer_id,
            "unexpected authority key identifier"
        );
    }
    enc.write_octetstring(5, &issuer_id)?;
    enc.write_struct_end()?;

    enc.write_octetstring(11, sig.to_bytes().as_slice())?;

    enc.write_struct_end()?;
    Ok(enc.data)
}
