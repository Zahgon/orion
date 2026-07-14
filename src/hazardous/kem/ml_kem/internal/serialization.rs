
use super::fe::{barrett_reduce, FieldElement};

#[cfg(test)]

fn bits_to_bytes(bits: &[u8], bytes: &mut [u8]) {
    debug_assert_eq!(bits.len() / 8, bytes.len());
    debug_assert!(bits.iter().all(|x| *x == 0 || *x == 1));
    debug_assert!(bytes.iter().all(|x| *x == 0));

    for (i, bit) in bits.iter().enumerate() {
        
        let byte_idx = i >> 3;
        
        bytes[byte_idx] += bit * (1 << (i & 7));
    }
}

pub fn bytes_to_bits(bytes: &[u8], bits: &mut [u8]) { panic!("STUB: not implemented") }

pub struct ByteSerialization;

impl ByteSerialization {
    
    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn encode_1(coefficients: &[FieldElement], out: &mut [u8]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn decode_1(inbytes: &[u8], out: &mut [FieldElement]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn encode_4(coefficients: &[FieldElement], out: &mut [u8]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn decode_4(inbytes: &[u8], out: &mut [FieldElement]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn encode_5(coefficients: &[FieldElement], out: &mut [u8]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn decode_5(inbytes: &[u8], out: &mut [FieldElement]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn encode_10(coefficients: &[FieldElement], out: &mut [u8]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn decode_10(inbytes: &[u8], out: &mut [FieldElement]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn encode_11(coefficients: &[FieldElement], out: &mut [u8]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn decode_11(inbytes: &[u8], out: &mut [FieldElement]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn encode_12(coefficients: &[FieldElement], out: &mut [u8]) { panic!("STUB: not implemented") }

    #[allow(clippy::identity_op, clippy::eq_op, clippy::erasing_op)]
    pub fn decode_12(inbytes: &[u8], out: &mut [FieldElement]) { panic!("STUB: not implemented") }
}

#[cfg(test)]
mod tests {
    use crate::hazardous::kem::ml_kem::internal::fe::KYBER_Q;

    use super::*;

    #[test]
    fn test_bits_to_bytes() {
        for i in 0..=u16::MAX {
            assert_eq!(i % 8, i & 7);
            assert_eq!(2u32.pow(i as u32 % 8), (1 << (i & 7) as u32));
        }

        let bits: [u8; 8] = [0, 1, 0, 1, 0, 1, 0, 0];
        let mut byte = [0u8; 1];
        bits_to_bytes(&bits, &mut byte);
        assert_eq!(byte[0], 42);

        let bits: [u8; 8] = [1, 1, 0, 1, 0, 0, 0, 1];
        let mut byte = [0u8; 1];
        bits_to_bytes(&bits, &mut byte);
        assert_eq!(byte[0], 139);
    }

    #[cfg(feature = "safe_api")]
    #[test]
    fn test_bit_byte_conversions() {
        use rand::prelude::*;

        let mut rng = rand::rng();

        const MAX_POLYCBD_SIZE: usize = 64 * 3;
        for size in 0..MAX_POLYCBD_SIZE {
            let mut bytes_actual = vec![0u8; size];
            let mut bytes_ref = vec![0u8; size];
            rng.fill_bytes(&mut bytes_ref);

            let mut bits = vec![0u8; size * 8];

            bytes_to_bits(&bytes_ref, &mut bits);
            bits_to_bytes(&bits, &mut bytes_actual);

            assert_eq!(bytes_ref, bytes_actual);
        }
    }

    #[test]
    fn test_bytedecode12_performs_mod() {
        let mut polynomial = [FieldElement::zero(); 256];
        for fe in polynomial.iter_mut() {
            fe.0 = KYBER_Q; 
        }

        let mut out_enc_12 = [0u8; 384];
        let mut polynomial_dst = [FieldElement::new(KYBER_Q / 2); 256];

        ByteSerialization::encode_12(&polynomial, &mut out_enc_12);
        ByteSerialization::decode_12(&out_enc_12, &mut polynomial_dst);
        assert_eq!(polynomial_dst, [FieldElement::zero(); 256]);

        for fe in polynomial.iter_mut() {
            fe.0 = KYBER_Q + 1; 
        }

        ByteSerialization::encode_12(&polynomial, &mut out_enc_12);
        ByteSerialization::decode_12(&out_enc_12, &mut polynomial_dst);
        assert_eq!(polynomial_dst, [FieldElement::new(1); 256]);
    }

    #[cfg(feature = "safe_api")]
    #[test]
    fn test_serialization_roundtrip() {
        let polynomial: Vec<FieldElement> = (0..256).map(|_| FieldElement::random()).collect();
        let mut polynomial_dst: Vec<FieldElement> =
            (0..256).map(|_| FieldElement::zero()).collect();

        debug_assert_eq!(polynomial.len(), 256);

        let mut out_enc_1 = [0u8; 32];
        let mut out_enc_4 = [0u8; 128];
        let mut out_enc_5 = [0u8; 160];
        let mut out_enc_10 = [0u8; 320];
        let mut out_enc_11 = [0u8; 352];
        let mut out_enc_12 = [0u8; 384];

        let mut expected_decoded: Vec<FieldElement> = polynomial.clone();
        for fe in expected_decoded.iter_mut() {
            fe.0 %= 1 << 1;
        }
        ByteSerialization::encode_1(&expected_decoded, &mut out_enc_1);
        ByteSerialization::decode_1(&out_enc_1, &mut polynomial_dst);
        assert_eq!(polynomial_dst, expected_decoded);

        let mut expected_decoded: Vec<FieldElement> = polynomial.clone();
        for fe in expected_decoded.iter_mut() {
            fe.0 %= 1 << 4;
        }
        ByteSerialization::encode_4(&expected_decoded, &mut out_enc_4);
        ByteSerialization::decode_4(&out_enc_4, &mut polynomial_dst);
        assert_eq!(polynomial_dst, expected_decoded);

        let mut expected_decoded: Vec<FieldElement> = polynomial.clone();
        for fe in expected_decoded.iter_mut() {
            fe.0 %= 1 << 5;
        }
        ByteSerialization::encode_5(&expected_decoded, &mut out_enc_5);
        ByteSerialization::decode_5(&out_enc_5, &mut polynomial_dst);
        assert_eq!(polynomial_dst, expected_decoded);

        let mut expected_decoded: Vec<FieldElement> = polynomial.clone();
        for fe in expected_decoded.iter_mut() {
            fe.0 %= 1 << 10;
        }
        ByteSerialization::encode_10(&expected_decoded, &mut out_enc_10);
        ByteSerialization::decode_10(&out_enc_10, &mut polynomial_dst);
        assert_eq!(polynomial_dst, expected_decoded);

        let mut expected_decoded: Vec<FieldElement> = polynomial.clone();
        for fe in expected_decoded.iter_mut() {
            fe.0 %= 1 << 11;
        }
        ByteSerialization::encode_11(&expected_decoded, &mut out_enc_11);
        ByteSerialization::decode_11(&out_enc_11, &mut polynomial_dst);
        assert_eq!(polynomial_dst, expected_decoded);

        ByteSerialization::encode_12(&polynomial, &mut out_enc_12);
        ByteSerialization::decode_12(&out_enc_12, &mut polynomial_dst);
        assert_eq!(polynomial_dst, polynomial);
    }
}
