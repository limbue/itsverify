use std::fmt;

use p256::ecdsa::signature::Verifier;
use p256::ecdsa::{Signature as P256Signature, VerifyingKey};
use rasn_its::ieee1609dot2::base_types::{
    Duration, EccP256CurvePoint, HashAlgorithm, PublicVerificationKey, Signature,
};
use rasn_its::ieee1609dot2::{
    Ieee1609Dot2Content, Ieee1609Dot2Data, SignerIdentifier, VerificationKeyIndicator,
};
use rasn_its::ts103097::EtsiTs103097Data;
use sha2::{Digest, Sha256};

/// 검증 성공 시 반환하는 요약 정보
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerificationReport {
    pub psid: String,
    pub generation_time_tai_us: u64,
    pub cert_id: String,
}

/// 사람이 바로 원인을 파악할 수 있는 진단 에러 타입
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidationError {
    CoerDecode(String),
    CoerEncode(String),
    NotSignedData,
    UnsupportedHashAlgorithm(String),
    UnsupportedSigner(String),
    UnsupportedCertificateType,
    UnsupportedKeyOrCurve(String),
    InvalidPublicKey(String),
    InvalidSignatureEncoding(String),
    MissingGenerationTime,
    CertificateExpired {
        generation_time_sec: u64,
        cert_start_sec: u64,
        cert_end_sec: u64,
    },
    MissingAppPermission {
        psid: String,
    },
    SignatureMismatch,
}

impl fmt::Display for ValidationError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::CoerDecode(e) => write!(f, "COER decode / ETSI constraint error: {e}"),
            Self::CoerEncode(e) => write!(f, "COER re-encode error: {e}"),
            Self::NotSignedData => write!(f, "content is not SignedData"),
            Self::UnsupportedHashAlgorithm(h) => {
                write!(f, "unsupported hash algorithm (only SHA-256 in prototype): {h}")
            }
            Self::UnsupportedSigner(s) => {
                write!(f, "unsupported signer identifier (expected single Certificate): {s}")
            }
            Self::UnsupportedCertificateType => {
                write!(f, "only explicit certificates are supported in Phase 1")
            }
            Self::UnsupportedKeyOrCurve(c) => {
                write!(f, "unsupported key/curve (only NIST P-256 in prototype): {c}")
            }
            Self::InvalidPublicKey(e) => write!(f, "invalid public key point: {e}"),
            Self::InvalidSignatureEncoding(e) => write!(f, "invalid signature encoding: {e}"),
            Self::MissingGenerationTime => write!(f, "headerInfo.generationTime is missing"),
            Self::CertificateExpired {
                generation_time_sec,
                cert_start_sec,
                cert_end_sec,
            } => write!(
                f,
                "certificate not valid at generationTime ({generation_time_sec}s TAI): valid window is [{cert_start_sec}s, {cert_end_sec}s)"
            ),
            Self::MissingAppPermission { psid } => {
                write!(f, "certificate does not authorize ITS-AID / PSID {psid}")
            }
            Self::SignatureMismatch => {
                write!(f, "ECDSA P-256 signature verification failed (message or header tampered)")
            }
        }
    }
}

impl std::error::Error for ValidationError {}

pub fn decode_1609dot2(bytes: &[u8]) -> Result<Ieee1609Dot2Data, rasn::error::DecodeError> {
    rasn::coer::decode::<Ieee1609Dot2Data>(bytes)
}

pub fn encode_1609dot2(data: &Ieee1609Dot2Data) -> Result<Vec<u8>, rasn::error::EncodeError> {
    rasn::coer::encode(data)
}

pub fn decode_ts103097(bytes: &[u8]) -> Result<EtsiTs103097Data, rasn::error::DecodeError> {
    rasn::coer::decode::<EtsiTs103097Data>(bytes)
}

/// IEEE 1609.2 Duration을 초(seconds) 단위로 변환
fn duration_to_seconds(d: &Duration) -> u64 {
    match *d {
        Duration::Microseconds(v) => u64::from(v) / 1_000_000,
        Duration::Milliseconds(v) => u64::from(v) / 1_000,
        Duration::Seconds(v) => u64::from(v),
        Duration::Minutes(v) => u64::from(v) * 60,
        Duration::Hours(v) => u64::from(v) * 3_600,
        Duration::SixtyHours(v) => u64::from(v) * 216_000,
        Duration::Years(v) => u64::from(v) * 31_556_952, // IEEE 1609.2 §6.4.17
    }
}

/// EccP256CurvePoint를 SEC1 바이트열로 변환해 p256 VerifyingKey 생성
/// (IEEE 1609.2 §6.4: 공개키에서는 x-only 및 Fill 금지)
fn p256_verifying_key_from_point(point: &EccP256CurvePoint) -> Result<VerifyingKey, ValidationError> {
    let sec1: Vec<u8> = match point {
        EccP256CurvePoint::CompressedY0(x) => {
            let mut buf = Vec::with_capacity(33);
            buf.push(0x02);
            buf.extend_from_slice(&**x);
            buf
        }
        EccP256CurvePoint::CompressedY1(x) => {
            let mut buf = Vec::with_capacity(33);
            buf.push(0x03);
            buf.extend_from_slice(&**x);
            buf
        }
        EccP256CurvePoint::Uncompressed(u) => {
            let mut buf = Vec::with_capacity(65);
            buf.push(0x04);
            buf.extend_from_slice(&*u.x);
            buf.extend_from_slice(&*u.y);
            buf
        }
        EccP256CurvePoint::XOnly(_) | EccP256CurvePoint::Fill(()) => {
            return Err(ValidationError::InvalidPublicKey(
                "x-only / fill point is not permitted for a verification key".to_string(),
            ));
        }
    };

    VerifyingKey::from_sec1_bytes(&sec1)
        .map_err(|e| ValidationError::InvalidPublicKey(e.to_string()))
}

/// EcdsaP256Signature에서 (r || s) 64바이트 추출
fn extract_p256_signature(sig: &Signature) -> Result<P256Signature, ValidationError> {
    let ecdsa = match sig {
        Signature::EcdsaNistP256(s) => s,
        other => {
            return Err(ValidationError::UnsupportedKeyOrCurve(format!("{other:?}")));
        }
    };

    let r_bytes: &[u8; 32] = match &ecdsa.r_sig {
        EccP256CurvePoint::XOnly(x)
        | EccP256CurvePoint::CompressedY0(x)
        | EccP256CurvePoint::CompressedY1(x) => &**x,
        EccP256CurvePoint::Uncompressed(u) => &*u.x,
        EccP256CurvePoint::Fill(()) => {
            return Err(ValidationError::InvalidSignatureEncoding(
                "rSig cannot be Fill".to_string(),
            ));
        }
    };

    let mut rs = [0u8; 64];
    rs[..32].copy_from_slice(r_bytes);
    rs[32..].copy_from_slice(&*ecdsa.s_sig);

    P256Signature::from_slice(&rs)
        .map_err(|e| ValidationError::InvalidSignatureEncoding(e.to_string()))
}

/// IEEE 1609.2 §5.3.1.2.2 입력 생성:
/// H(COER(tbsData)) || H(COER(signerCertificate)) (64바이트)
fn compute_signed_data_hash_input(tbs_coer: &[u8], cert_coer: &[u8]) -> [u8; 64] {
    let tbs_hash = Sha256::digest(tbs_coer);
    let cert_hash = Sha256::digest(cert_coer);

    let mut combined = [0u8; 64];
    combined[..32].copy_from_slice(&tbs_hash);
    combined[32..].copy_from_slice(&cert_hash);
    combined
}

/// ETSI TS 103 097 SignedData (COER) 파싱 + 유효기간 + PSID 권한 + P-256 서명 검증
pub fn verify_signed_ts103097(bytes: &[u8]) -> Result<VerificationReport, ValidationError> {
    // 1. COER 디코딩 (rasn-its가 ETSI TS 103 097 내부 제약도 함께 검사)
    let etsi_data =
        decode_ts103097(bytes).map_err(|e| ValidationError::CoerDecode(e.to_string()))?;

    let signed_data = match &etsi_data.content {
        Ieee1609Dot2Content::SignedData(sd) => sd,
        _ => return Err(ValidationError::NotSignedData),
    };

    // 2. 해시 알고리즘 확인
    if signed_data.hash_id != HashAlgorithm::Sha256 {
        return Err(ValidationError::UnsupportedHashAlgorithm(format!(
            "{:?}",
            signed_data.hash_id
        )));
    }

    // 3. 서명자 인증서 추출 (ETSI TS 103 097: 단일 명시적 인증서)
    let cert = match &signed_data.signer {
        SignerIdentifier::Certificate(certs) if certs.len() == 1 => &certs[0],
        other => {
            return Err(ValidationError::UnsupportedSigner(format!("{other:?}")));
        }
    };

    if !cert.is_explicit() {
        return Err(ValidationError::UnsupportedCertificateType);
    }

    // 4. 인증서 공개키 추출 (NIST P-256)
    let verifying_key = match &cert.to_be_signed.verify_key_indicator {
        VerificationKeyIndicator::VerificationKey(PublicVerificationKey::EcdsaNistP256(point)) => {
            p256_verifying_key_from_point(point)?
        }
        other => {
            return Err(ValidationError::UnsupportedKeyOrCurve(format!("{other:?}")));
        }
    };

    // 5. 메시지 generationTime과 인증서 유효기간 대조
    let gen_time_us = signed_data
        .tbs_data
        .header_info
        .generation_time
        .as_ref()
        .ok_or(ValidationError::MissingGenerationTime)?
        .0;
    let gen_time_sec = gen_time_us / 1_000_000;

    let vp = &cert.to_be_signed.validity_period;
    let cert_start_sec = u64::from(vp.start.0);
    let cert_end_sec = cert_start_sec.saturating_add(duration_to_seconds(&vp.duration));

    if gen_time_sec < cert_start_sec || gen_time_sec >= cert_end_sec {
        return Err(ValidationError::CertificateExpired {
            generation_time_sec: gen_time_sec,
            cert_start_sec,
            cert_end_sec,
        });
    }

    // 6. ITS-AID (PSID) 권한 확인
    let msg_psid = &signed_data.tbs_data.header_info.psid;
    let authorized = cert
        .to_be_signed
        .app_permissions
        .as_ref()
        .map(|perms| perms.iter().any(|entry| &entry.psid == msg_psid))
        .unwrap_or(false);

    if !authorized {
        return Err(ValidationError::MissingAppPermission {
            psid: msg_psid.0.to_string(),
        });
    }

    // 7. IEEE 1609.2 §5.3.1.2.2 서명 검증
    // VerifyingKey::verify는 입력(64B)을 SHA-256으로 해시한 뒤 ECDSA P-256 검증을 수행
    let tbs_coer = rasn::coer::encode(&signed_data.tbs_data)
        .map_err(|e| ValidationError::CoerEncode(e.to_string()))?;
    let cert_coer =
        rasn::coer::encode(cert).map_err(|e| ValidationError::CoerEncode(e.to_string()))?;

    let hash_input = compute_signed_data_hash_input(&tbs_coer, &cert_coer);
    let p256_sig = extract_p256_signature(&signed_data.signature)?;

    verifying_key
        .verify(&hash_input, &p256_sig)
        .map_err(|_| ValidationError::SignatureMismatch)?;

    Ok(VerificationReport {
        psid: msg_psid.0.to_string(),
        generation_time_tai_us: gen_time_us,
        cert_id: format!("{:?}", cert.to_be_signed.id),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::SigningKey;
    use rasn::types::{FixedOctetString, Integer, OctetString};
    use rasn_its::ieee1609dot2::base_types::{
        CrlSeries, EcdsaP256Signature, HashedId3, Hostname, Opaque, Psid, PsidSsp,
        SequenceOfPsidSsp, Time32, Time64, ValidityPeriod,
    };
    use rasn_its::ieee1609dot2::{
        Certificate, CertificateBase, CertificateId, CertificateType, ExplicitCertificate,
        HeaderInfo, IssuerIdentifier, SequenceOfCertificate, SignedData, SignedDataPayload,
        ToBeSignedCertificate, ToBeSignedData,
    };

    /// 합성(synthetic) ETSI TS 103 097 SignedData COER 패킷 생성 헬퍼 (공개 규격 기반 테스트용)
    fn build_synthetic_signed_packet(
        cert_psid: u64,
        msg_psid: u64,
        cert_start_sec: u32,
        cert_duration_hours: u16,
        msg_gen_time_sec: u64,
        payload_bytes: &'static [u8],
    ) -> Vec<u8> {
        // 결정론적 테스트용 P-256 비밀키 (실제 운용 키 아님)
        let signing_key = SigningKey::from_slice(&[0x42u8; 32]).expect("valid test key");
        let verifying_key = signing_key.verifying_key();

        // 공개키를 IEEE 1609.2 compressed-y-0 / compressed-y-1 형식으로 인코딩
        //let sec1 = verifyingkey.to_encoded_point(true);
        let sec1 = verifying_key.to_sec1_point(true);
        let sec1_bytes = sec1.as_bytes();
        let mut x_arr = [0u8; 32];
        x_arr.copy_from_slice(&sec1_bytes[1..33]);
        let pub_point = match sec1_bytes[0] {
            0x02 => EccP256CurvePoint::CompressedY0(FixedOctetString::new(x_arr)),
            0x03 => EccP256CurvePoint::CompressedY1(FixedOctetString::new(x_arr)),
            other => panic!("unexpected SEC1 prefix: {other:#x}"),
        };

        // 1. 합성 명시적 인증서(ExplicitCertificate) 생성
        let tbs_cert = ToBeSignedCertificate::builder()
            .id(CertificateId::Name(Hostname("synthetic-at-01".to_string())))
            .craca_id(HashedId3(FixedOctetString::new([0x00, 0x00, 0x00])))
            .crl_series(CrlSeries(0))
            .validity_period(ValidityPeriod {
                start: Time32(cert_start_sec),
                duration: Duration::Hours(cert_duration_hours),
            })
            .app_permissions(SequenceOfPsidSsp(vec![PsidSsp {
                psid: Psid(Integer::from(cert_psid)),
                ssp: None,
            }]))
            .verify_key_indicator(VerificationKeyIndicator::VerificationKey(
                PublicVerificationKey::EcdsaNistP256(pub_point),
            ))
            .build()
            .expect("valid ToBeSignedCertificate");

        // 자체 서명 인증서 서명 계산: SHA256(COER(tbsCert)) || SHA256("")
        let tbs_cert_coer = rasn::coer::encode(&tbs_cert).expect("encode tbsCert");
        let cert_hash_input = compute_signed_data_hash_input(&tbs_cert_coer, b"");
        let cert_sig: P256Signature = signing_key.sign(&cert_hash_input);
        let cert_sig_bytes = cert_sig.to_bytes();
        let mut cert_r = [0u8; 32];
        let mut cert_s = [0u8; 32];
        cert_r.copy_from_slice(&cert_sig_bytes[..32]);
        cert_s.copy_from_slice(&cert_sig_bytes[32..]);

        let cert_base = CertificateBase::builder()
            .r#type(CertificateType::Explicit)
            .issuer(IssuerIdentifier::VSelf(HashAlgorithm::Sha256))
            .to_be_signed(tbs_cert)
            .signature(Signature::EcdsaNistP256(EcdsaP256Signature {
                r_sig: EccP256CurvePoint::XOnly(FixedOctetString::new(cert_r)),
                s_sig: FixedOctetString::new(cert_s),
            }))
            .build();

        let explicit_cert = ExplicitCertificate::new(cert_base).expect("valid explicit cert");
        let cert = Certificate::from(explicit_cert);

        // 2. ToBeSignedData 생성
        let inner_unsecured = Ieee1609Dot2Data {
            protocol_version: 3,
            content: Ieee1609Dot2Content::UnsecuredData(Opaque(OctetString::from_static(
                payload_bytes,
            ))),
        };
        let payload = SignedDataPayload::builder()
            .data(inner_unsecured)
            .build()
            .expect("valid SignedDataPayload");

        let header_info = HeaderInfo::builder()
            .psid(Psid(Integer::from(msg_psid)))
            .generation_time(Time64(msg_gen_time_sec * 1_000_000))
            .build();

        let tbs_data = ToBeSignedData {
            payload,
            header_info,
        };

        // 3. 메시지 ECDSA P-256 서명 계산 (IEEE 1609.2 §5.3.1.2.2)
        let tbs_coer = rasn::coer::encode(&tbs_data).expect("encode tbsData");
        let cert_coer = rasn::coer::encode(&cert).expect("encode cert");
        let msg_hash_input = compute_signed_data_hash_input(&tbs_coer, &cert_coer);
        let msg_sig: P256Signature = signing_key.sign(&msg_hash_input);
        let msg_sig_bytes = msg_sig.to_bytes();
        let mut r_arr = [0u8; 32];
        let mut s_arr = [0u8; 32];
        r_arr.copy_from_slice(&msg_sig_bytes[..32]);
        s_arr.copy_from_slice(&msg_sig_bytes[32..]);

        let signed_data = SignedData {
            hash_id: HashAlgorithm::Sha256,
            tbs_data,
            signer: SignerIdentifier::Certificate(SequenceOfCertificate(vec![cert])),
            signature: Signature::EcdsaNistP256(EcdsaP256Signature {
                r_sig: EccP256CurvePoint::XOnly(FixedOctetString::new(r_arr)),
                s_sig: FixedOctetString::new(s_arr),
            }),
        };

        let dot2 = Ieee1609Dot2Data {
            protocol_version: 3,
            content: Ieee1609Dot2Content::SignedData(Box::new(signed_data)),
        };
        let etsi_msg = EtsiTs103097Data::try_from(dot2).expect("valid EtsiTs103097Data");

        rasn::coer::encode(&etsi_msg).expect("COER encode SignedData")
    }

    #[test]
    fn roundtrip_unsecured_data() {
        let payload = OctetString::from_static(b"hello-v2x");
        let msg = Ieee1609Dot2Data {
            protocol_version: 3,
            content: Ieee1609Dot2Content::UnsecuredData(Opaque(payload)),
        };

        let encoded = encode_1609dot2(&msg).expect("COER encode failed");
        let decoded = decode_1609dot2(&encoded).expect("COER decode failed");
        assert_eq!(msg, decoded);
        assert_eq!(encoded[0], 0x03);
    }

    #[test]
    fn verify_valid_signed_ts103097_p256() {
        // CAM ITS-AID = 36, 인증서 유효기간: 700_000_000s ~ +24시간, 메시지 시각: +1시간
        let packet = build_synthetic_signed_packet(
            36,
            36,
            700_000_000,
            24,
            700_003_600,
            b"CAM-synthetic-payload",
        );

        let report = verify_signed_ts103097(&packet).expect("valid signed packet must pass");
        println!("VERIFIED ({} bytes): {:?}", packet.len(), report);
        assert_eq!(report.psid, "36");
    }

    #[test]
    fn reject_tampered_payload_with_signature_mismatch() {
        let mut packet = build_synthetic_signed_packet(
            36,
            36,
            700_000_000,
            24,
            700_003_600,
            b"CAM-synthetic-payload",
        );

        // COER 구조는 그대로 두고 페이로드 바이트 1비트만 변조
        let needle = b"CAM-synthetic-payload";
        let pos = packet
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("payload bytes must appear in COER packet");
        packet[pos] ^= 0x01;

        let err = verify_signed_ts103097(&packet).expect_err("tampered packet must fail");
        println!("TAMPER DIAGNOSTIC: {err}");
        assert_eq!(err, ValidationError::SignatureMismatch);
    }

    #[test]
    fn reject_unauthorized_psid() {
        // 인증서는 CAM(36)만 허용하지만 메시지는 DENM(37)으로 서명
        let packet = build_synthetic_signed_packet(
            36,
            37,
            700_000_000,
            24,
            700_003_600,
            b"DENM-unauthorized",
        );

        let err = verify_signed_ts103097(&packet).expect_err("unauthorized PSID must fail");
        println!("PERMISSION DIAGNOSTIC: {err}");
        assert_eq!(
            err,
            ValidationError::MissingAppPermission {
                psid: "37".to_string()
            }
        );
    }

    #[test]
    fn reject_expired_certificate() {
        // 인증서 유효기간: 24시간(86400초), 메시지 시각: +48시간 뒤 (만료됨)
        let packet = build_synthetic_signed_packet(
            36,
            36,
            700_000_000,
            24,
            700_000_000 + 48 * 3600,
            b"CAM-expired",
        );

        let err = verify_signed_ts103097(&packet).expect_err("expired certificate must fail");
        println!("EXPIRY DIAGNOSTIC: {err}");
        assert!(matches!(err, ValidationError::CertificateExpired { .. }));
    }
}
