use bb84_sim::{Attack, Params};
use hybrid_qkd_pqc::establish;
use lwe_kem::hex;

fn main() {
    for (name, attack) in [("Canal limpio", Attack::None), ("Con Eve (intercept-resend)", Attack::InterceptResend)] {
        let p = Params { pulses: 20_000, mu: 0.5, eta: 1.0, noise: 0.0, attack, seed: 7 };
        let r = establish(&p, 42);
        println!("── {name} ──");
        println!("QBER estimado: {:.1}%", r.qber * 100.0);
        println!("Clave cuántica usada: {}", if r.qkd_used { "sí (híbrido)" } else { "no (solo PQC)" });
        println!("Clave Alice: {}", hex(&r.key_alice));
        println!("Clave Bob:   {}", hex(&r.key_bob));
        println!("¿Coinciden?  {}\n", r.key_alice == r.key_bob);
    }
}
