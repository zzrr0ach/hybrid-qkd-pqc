# hybrid-qkd-pqc

Experimento de **establecimiento híbrido de claves**: mezcla una clave de **BB84** (QKD) con el secreto de un **KEM postcuántico** (LWE).

```
clave_final = SHA-256( "hybrid-qkd-pqc/v1" || ¿QKD usada? || clave_QKD || secreto_PQC || H(texto cifrado) )
```

Idea: si la QKD falla (espía, ruido) o el KEM se rompe, la clave final sigue protegida por el otro mecanismo. Si el QBER supera el umbral (11 %), se descarta la parte cuántica y se degrada a solo PQC.

## Dependencias (repos hermanos)

- [`bb84-sim`](https://github.com/zzrr0ach/bb84-sim)
- [`lwe-kem`](https://github.com/zzrr0ach/lwe-kem)

Publica primero esos dos. Para desarrollar con copias locales, crea `.cargo/config.toml`:

```toml
[patch."https://github.com/zzrr0ach/bb84-sim"]
bb84-sim = { path = "../bb84-sim" }
[patch."https://github.com/zzrr0ach/lwe-kem"]
lwe-kem = { path = "../lwe-kem" }
```

## Uso

```bash
cargo run --release
cargo test
```

## Límites

- Educativo; hereda todas las limitaciones de los dos proyectos base.
- Sin reconciliación de errores: se exigen claves idénticas tras el cribado.
- La amplificación de privacidad es un simple hash, no un hash universal.
- Sin autenticación del canal clásico (BB84 la requiere: sin ella, hombre en el medio).

## Hoja de ruta

- [ ] Reconciliación de errores (Cascade)
- [ ] Autenticación del canal clásico (Wegman-Carter)
- [ ] Amplificación de privacidad con hash universal
- [ ] Escenario PNS con estados señuelo

Licencia: MIT
