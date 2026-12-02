use rasn_its::ieee1609dot2::Ieee1609Dot2Data;
use rasn_its::ts103097::EtsiTs103097Data;

pub fn decode_1609dot2(bytes: &[u8]) -> Result<Ieee1609Dot2Data, rasn::error::DecodeError> {
    rasn::coer::decode::<Ieee1609Dot2Data>(bytes)
}

pub fn encode_1609dot2(data: &Ieee1609Dot2Data) -> Result<Vec<u8>, rasn::error::EncodeError> {
    rasn::coer::encode(data)
}

pub fn decode_ts103097(bytes: &[u8]) -> Result<EtsiTs103097Data, rasn::error::DecodeError> {
    rasn::coer::decode::<EtsiTs103097Data>(bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use rasn::types::OctetString;
    use rasn_its::ieee1609dot2::base_types::Opaque;
    use rasn_its::ieee1609dot2::Ieee1609Dot2Content;

    #[test]
    fn roundtrip_unsecured_data() {
        let payload = OctetString::from_static(b"hello-v2x");
        let msg = Ieee1609Dot2Data {
            protocol_version: 3,
            content: Ieee1609Dot2Content::UnsecuredData(Opaque(payload)),
        };

        let encoded = encode_1609dot2(&msg).expect("COER encode failed");
        println!("Encoded COER ({} bytes): {:02x?}", encoded.len(), encoded);

        let decoded = decode_1609dot2(&encoded).expect("COER decode failed");
        assert_eq!(msg, decoded);
        assert_eq!(encoded[0], 0x03);
    }
}
