//! Establecimiento híbrido de claves: la clave final depende de BB84 *y* de un
//! KEM postcuántico. Si uno de los dos resiste, la clave final sigue siendo secreta.
//! Educativo: ver las limitaciones en el README.

use bb84_sim::{Outcome, Params};
use lwe_kem::{decaps, encaps, keygen, sha256, XorShift};

/// Umbral de QBER por encima del cual se descarta la clave cuántica.
pub const QBER_LIMIT: f64 = 0.11;

pub struct HybridResult {
    pub key_alice: [u8; 32],
    pub key_bob: [u8; 32],
    /// ¿Se mezcló la clave cuántica? (false => solo PQC)
    pub qkd_used: bool,
    pub qber: f64,
}

pub fn pack_bits(bits: &[bool]) -> Vec<u8> {
    bits.chunks(8)
        .map(|c| c.iter().enumerate().fold(0u8, |acc, (i, &b)| acc | ((b as u8) << i)))
        .collect()
}

/// Combina las dos claves con separación de dominio y el hash del texto cifrado.
pub fn combine(qkd: &[u8; 32], qkd_used: bool, pqc: &[u8; 32], ct_hash: &[u8; 32]) -> [u8; 32] {
    let mut input = Vec::new();
    input.extend_from_slice(b"hybrid-qkd-pqc/v1");
    input.push(qkd_used as u8);
    input.extend_from_slice(qkd);
    input.extend_from_slice(pqc);
    input.extend_from_slice(ct_hash);
    sha256(&input)
}

/// Estima el QBER con 1 de cada 10 bits (que se descartan) y devuelve
/// (qber, clave_alice, clave_bob) con el resto.
fn split_sample(out: &Outcome) -> (f64, Vec<bool>, Vec<bool>) {
    let (mut test_n, mut test_err) = (0usize, 0usize);
    let (mut ka, mut kb) = (Vec::new(), Vec::new());
    for (i, (a, b)) in out.alice_key.iter().zip(out.bob_key.iter()).enumerate() {
        if i % 10 == 0 {
            test_n += 1;
            if a != b {
                test_err += 1;
            }
        } else {
            ka.push(*a);
            kb.push(*b);
        }
    }
    let qber = if test_n == 0 { 1.0 } else { test_err as f64 / test_n as f64 };
    (qber, ka, kb)
}

pub fn establish(qkd: &Params, kem_seed: u64) -> HybridResult {
    // 1) QKD
    let out = bb84_sim::run(qkd);
    let (qber, ka, kb) = split_sample(&out);
    // TODO: reconciliación de errores. Por ahora, exigimos claves idénticas.
    let qkd_used = qber <= QBER_LIMIT && ka.len() >= 128 && ka == kb;

    // 2) PQC
    let mut rng = XorShift::new(kem_seed);
    let (pk, sk) = keygen(&mut rng);
    let (ct, ss_bob) = encaps(&pk, &mut rng);
    let ss_alice = decaps(&sk, &ct);
    let ct_hash = sha256(&ct.to_bytes());

    // 3) Amplificación de privacidad tosca (hash) y combinación
    let (qa, qb) = if qkd_used {
        (sha256(&pack_bits(&ka)), sha256(&pack_bits(&kb)))
    } else {
        ([0u8; 32], [0u8; 32])
    };

    HybridResult {
        key_alice: combine(&qa, qkd_used, &ss_alice, &ct_hash),
        key_bob: combine(&qb, qkd_used, &ss_bob, &ct_hash),
        qkd_used,
        qber,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bb84_sim::Attack;

    fn params(attack: Attack) -> Params {
        Params { pulses: 20_000, mu: 0.5, eta: 1.0, noise: 0.0, attack, seed: 3 }
    }

    #[test]
    fn canal_limpio_usa_qkd_y_claves_coinciden() {
        let r = establish(&params(Attack::None), 11);
        assert!(r.qkd_used);
        assert_eq!(r.key_alice, r.key_bob);
    }

    #[test]
    fn con_espia_se_descarta_qkd_pero_queda_pqc() {
        let r = establish(&params(Attack::InterceptResend), 11);
        assert!(!r.qkd_used);
        assert!(r.qber > 0.2);
        assert_eq!(r.key_alice, r.key_bob);
    }

    #[test]
    fn empaquetar_bits() {
        assert_eq!(pack_bits(&[true, false, true, false, false, false, false, false, true]), vec![0b101, 1]);
    }
}
