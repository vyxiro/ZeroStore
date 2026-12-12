//! PBES2 (AES + PBKDF2) decryption for PKCS#12 bags.
//!
//! `p12` 0.6 only understands legacy PKCS#12 PBE (RC2/3DES + SHA-1). Certificates
//! exported by modern OpenSSL (3.x) — and several sideloading tools — use
//! PBES2/PBKDF2/AES-CBC instead, which this module decrypts directly with the
//! `aes`/`cbc`/`pbkdf2` crates already in the dependency tree. No new deps.

use aes::cipher::generic_array::GenericArray;

const OID_PBES2: &str = "1.2.840.113549.1.5.13";
const OID_PBKDF2: &str = "1.2.840.113549.1.5.12";
const OID_PKCS7_DATA: &str = "1.2.840.113549.1.7.1";
const OID_PKCS7_ENCRYPTED: &str = "1.2.840.113549.1.7.6";
const OID_SHROUDED_KEY_BAG: &str = "1.2.840.113549.1.12.10.1.2";
const OID_CERT_BAG: &str = "1.2.840.113549.1.12.10.1.3";
const OID_X509_CERT_TYPE: &str = "1.2.840.113549.1.9.22.1";
const OID_PRF_SHA256: &str = "2.16.840.1.101.3.4.2.2";
const OID_PRF_SHA512: &str = "2.16.840.1.101.3.4.2.3";
// PKCS#5 v2.0 PRF OIDs live under the RSA arc for PBES2 in PKCS#12
// (e.g. OpenSSL writes hmacWithSHA256 = 1.2.840.113549.2.9).
const OID_HMAC_SHA256: &str = "1.2.840.113549.2.9";
const OID_HMAC_SHA384: &str = "1.2.840.113549.2.10";
const OID_HMAC_SHA512: &str = "1.2.840.113549.2.11";

/// Minimal ASN.1 TLV over a borrowed slice — just enough for PKCS#12.
struct Tlv<'a> {
    constructed: bool,
    value: &'a [u8],
}

/// Returns `(tlv, rest)` reading a single TLV from the front of `data`.
fn read_tlv(data: &[u8]) -> Option<(Tlv<'_>, &[u8])> {
    if data.len() < 2 {
        return None;
    }
    let constructed = data[0] & 0x20 != 0;
    let len_byte = data[1];
    let (value_len, header_len) = if len_byte & 0x80 == 0 {
        (len_byte as usize, 2)
    } else {
        let n = (len_byte & 0x7f) as usize;
        if n == 0 || n > 4 || data.len() < 2 + n {
            return None;
        }
        let mut len = 0usize;
        for b in &data[2..2 + n] {
            len = (len << 8) | *b as usize;
        }
        (len, 2 + n)
    };
    if data.len() < header_len + value_len {
        return None;
    }
    Some((
        Tlv {
            constructed,
            value: &data[header_len..header_len + value_len],
        },
        &data[header_len + value_len..],
    ))
}

fn children(data: &[u8]) -> Option<Vec<Tlv<'_>>> {
    let mut out = Vec::new();
    let mut rest = data;
    while !rest.is_empty() {
        let (tlv, next) = read_tlv(rest)?;
        out.push(tlv);
        rest = next;
    }
    Some(out)
}

fn sequence(value: &[u8]) -> Option<Vec<Tlv<'_>>> {
    children(value)
}

/// OID dotted string from a DER OID TLV *content* (tag+header already stripped).
fn oid_string(value: &[u8]) -> Option<String> {
    let mut out = String::new();
    let mut acc = 0u64;
    let mut first = true;
    for b in value {
        acc = (acc << 7) | (b & 0x7f) as u64;
        if b & 0x80 == 0 {
            if first {
                let top = acc / 40;
                out.push_str(&format!("{top}.{}", acc - top * 40));
                first = false;
            } else {
                out.push_str(&format!(".{acc}"));
            }
            acc = 0;
        }
    }
    (acc == 0 && !out.is_empty()).then_some(out)
}

fn oid_eq(value: &[u8], dotted: &str) -> bool {
    oid_string(value).as_deref() == Some(dotted)
}

/// Dotted-OID rendering for diagnostics (CLI `debug-p12`).
pub fn debug_oid(content: &[u8]) -> String {
    oid_string(content).unwrap_or_else(|| "<bad oid>".to_string())
}

/// PKCS#12 password encoding: BMPString = UTF-16BE + NUL (RFC 7292).
fn pbe_password_bytes(password: &str) -> Vec<u8> {
    let mut bytes: Vec<u8> = password.encode_utf16().flat_map(u16::to_be_bytes).collect();
    bytes.extend_from_slice(&[0x00, 0x00]);
    bytes
}

fn read_uint(bytes: &[u8]) -> Option<u32> {
    let mut v = 0u32;
    for b in bytes {
        v = (v << 8) | *b as u32;
    }
    Some(v)
}

/// AES-CBC + PKCS7 decrypt, key size picked from the scheme OID suffix
/// (`.2` = AES-128, `.22` = AES-192, `.42` = AES-256). CBC is implemented
/// directly over `aes` block decrypts so padding/IV semantics are explicit.
fn aes_cbc_decrypt(scheme: &str, key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>> {
    match scheme.rsplit('.').next()? {
        "2" => cbc_raw::<aes::Aes128>(key, iv, ciphertext),
        "22" => cbc_raw::<aes::Aes192>(key, iv, ciphertext),
        "42" => cbc_raw::<aes::Aes256>(key, iv, ciphertext),
        _ => None,
    }
}

fn cbc_raw<C>(key: &[u8], iv: &[u8], ciphertext: &[u8]) -> Option<Vec<u8>>
where
    C: aes::cipher::KeyInit + aes::cipher::BlockDecrypt,
{
    if ciphertext.is_empty() || ciphertext.len() % 16 != 0 || iv.len() != 16 {
        return None;
    }
    let cipher = C::new_from_slice(key).ok()?;

    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev: [u8; 16] = iv.try_into().ok()?;
    for chunk in ciphertext.chunks_exact(16) {
        let mut block = GenericArray::clone_from_slice(chunk);
        cipher.decrypt_block(&mut block);
        for (b, p) in block.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        prev.copy_from_slice(chunk);
        out.extend_from_slice(block.as_slice());
    }

    // PKCS7 unpad.
    let pad = *out.last()? as usize;
    if pad == 0 || pad > 16 || pad > out.len() {
        return None;
    }
    if out[out.len() - pad..].iter().any(|&b| b as usize != pad) {
        return None;
    }
    out.truncate(out.len() - pad);
    Some(out)
}

/// Parses a PBES2 AlgorithmIdentifier and derives the AES key via PBKDF2.
fn parse_pbes2(params_tlv: &Tlv<'_>, password: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let parts = sequence(params_tlv.value)?; // [kdfAlgId, encAlgId]
    if parts.len() != 2 {
        return None;
    }
    let kdf = sequence(parts[0].value)?; // [OID pbkdf2, params]
    if kdf.len() != 2 || !oid_eq(kdf[0].value, OID_PBKDF2) {
        return None;
    }
    let kdf_params = sequence(kdf[1].value)?; // [salt, iters, [keyLen], [prf]]
    if kdf_params.len() < 2 {
        return None;
    }
    let salt = kdf_params[0].value;
    let iterations = read_uint(kdf_params[1].value)?;
    // The PRF is the only constructed child after salt/iters; keyLength is a
    // primitive INTEGER, so scan rather than assume a fixed index.
    let prf = kdf_params
        .iter()
        .skip(2)
        .find(|t| t.constructed)
        .and_then(|t| sequence(t.value))
        .and_then(|alg| alg.first().and_then(|t| oid_string(t.value)));

    let scheme = sequence(parts[1].value)?; // [OID aes..., IV]
    if scheme.len() != 2 {
        return None;
    }
    let scheme_oid = oid_string(scheme[0].value)?;
    let iv = scheme[1].value.to_vec();
    let key_len: usize = match scheme_oid.rsplit('.').next()? {
        "2" => 16,
        "22" => 24,
        "42" => 32,
        _ => return None,
    };

    let mut key = vec![0u8; key_len];
    let pw = pbe_password_bytes(password);
    match prf.as_deref() {
        Some(OID_PRF_SHA256) | Some(OID_HMAC_SHA256) => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha256>(&pw, salt, iterations, &mut key)
        }
        Some(OID_HMAC_SHA384) => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha384>(&pw, salt, iterations, &mut key)
        }
        Some(OID_PRF_SHA512) | Some(OID_HMAC_SHA512) => {
            pbkdf2::pbkdf2_hmac::<sha2::Sha512>(&pw, salt, iterations, &mut key)
        }
        _ => pbkdf2::pbkdf2_hmac::<sha1::Sha1>(&pw, salt, iterations, &mut key),
    }
    if std::env::var_os("ZEROSTORE_P12_DEBUG").is_some() {
        eprintln!("[p12_pbes2] kdf: prf={prf:?} iters={iterations} saltlen={} keylen={key_len} pwlen={} salt={} key={}",
            salt.len(), pw.len(),
            salt.iter().map(|b| format!("{b:02x}")).collect::<String>(),
            key.iter().map(|b| format!("{b:02x}")).collect::<String>());
    }
    Some((key, iv))
}

/// Decrypts `algid` + `ciphertext` when the algorithm is PBES2.
fn decrypt_pbes2(algid: &Tlv<'_>, ciphertext: &[u8], password: &str) -> Option<Vec<u8>> {
    let dbg = std::env::var_os("ZEROSTORE_P12_DEBUG").is_some();
    let alg_parts = sequence(algid.value)?;
    if dbg {
        eprintln!("[p12_pbes2] decrypt: alg children={} oid={:?}",
            alg_parts.len(), alg_parts.first().and_then(|t| oid_string(t.value)));
    }
    if alg_parts.len() != 2 || !oid_eq(alg_parts[0].value, OID_PBES2) {
        return None;
    }
    let (key, iv) = parse_pbes2_dbg(&alg_parts[1], password, dbg)?;
    // The cipher selector is the *encryptionScheme* AlgId - the SECOND child
    // of the PBES2 params - whose own first child is the AES OID.
    let params_children = sequence(alg_parts[1].value)?;
    let scheme_tlv = params_children.get(1)?;
    let sch = sequence(scheme_tlv.value)?;
    let scheme_oid = sch.first().and_then(|t| oid_string(t.value))?;
    let out = aes_cbc_decrypt(&scheme_oid, &key, &iv, ciphertext);
    if dbg {
        eprintln!("[p12_pbes2] aes decrypt ({scheme_oid}): {} bytes (key {}B iv {}B)",
            out.as_ref().map(|o| o.len()).unwrap_or(0), key.len(), iv.len());
    }
    out
}

fn parse_pbes2_dbg(params_tlv: &Tlv<'_>, password: &str, dbg: bool) -> Option<(Vec<u8>, Vec<u8>)> {
    let result = parse_pbes2(params_tlv, password);
    if dbg {
        eprintln!("[p12_pbes2] parse_pbes2: {}", result.is_some());
    }
    result
}

/// Extracts `(cert_der, pkcs8_key_der)` from a PBES2/AES-encrypted PKCS#12.
pub fn extract_cert_and_key(bytes: &[u8], password: &str) -> Option<(Vec<u8>, Vec<u8>)> {
    let dbg = std::env::var_os("ZEROSTORE_P12_DEBUG").is_some();
    macro_rules! trace {
        ($($arg:tt)*) => {
            if dbg { eprintln!("[p12_pbes2] {}", format!($($arg)*)); }
        };
    }

    let (pfx, _) = read_tlv(bytes)?;
    let top = sequence(pfx.value)?;
    trace!("PFX children: {}", top.len());
    if top.len() < 2 {
        return None;
    }
    // authSafe ContentInfo: SEQUENCE { OID pkcs7-data, [0] EXPLICIT OCTET STRING }
    let auth_safe = sequence(top[1].value)?;
    trace!("authSafe info children: {}", auth_safe.len());
    if auth_safe.len() != 2 || !oid_eq(auth_safe[0].value, OID_PKCS7_DATA) {
        trace!("authSafe content type mismatch: {:?}", oid_string(auth_safe[0].value));
        return None;
    }
    let outer_octet = children(&auth_safe[1].value)?; // [0] wrapper
    let authenticated_safe = children(outer_octet.first()?.value)?; // OCTET STRING
    let inner_infos = sequence(authenticated_safe.first()?.value)?;
    trace!("inner ContentInfos: {}", inner_infos.len());

    let mut cert_der: Option<Vec<u8>> = None;
    let mut key_der: Option<Vec<u8>> = None;

    for info in inner_infos {
        let parts = sequence(info.value)?;
        if parts.len() != 2 {
            continue;
        }
        let content_type = oid_string(parts[0].value)?;
        let explicit = children(&parts[1].value)?;
        let octet = explicit.first()?.value;

        let safe_contents: Vec<u8> = match content_type.as_str() {
            OID_PKCS7_DATA => octet.to_vec(),
            // EncryptedData: SEQUENCE { ver, EncryptedContentInfo }
            OID_PKCS7_ENCRYPTED => {
                let enc = sequence(octet)?;
                let eci = sequence(enc.get(1)?.value)?;
                trace!("encryptedData ECI children: {}", eci.len());
                if eci.len() < 3 {
                    continue;
                }
                let ciphertext = if eci[2].constructed {
                    children(eci[2].value).and_then(|c| c.first().map(|o| o.value.to_vec()))?
                } else {
                    eci[2].value.to_vec()
                };
                trace!("ciphertext: {} bytes", ciphertext.len());
                match decrypt_pbes2(&eci[1], &ciphertext, password) {
                    Some(pt) => {
                        trace!("PBES2 decrypt OK: {} bytes", pt.len());
                        pt
                    }
                    None => {
                        trace!("PBES2 decrypt FAILED for ECI");
                        continue;
                    }
                }
            }
            other => {
                trace!("skipping content type {other}");
                continue;
            }
        };

        // The decrypted/plain octets carry a complete DER SEQUENCE TLV
        // (SafeContents), not bare content — strip the outer header first.
        let (sc_tlv, _) = read_tlv(&safe_contents)?;
        let bags = sequence(sc_tlv.value)?;
        trace!("safeContents: {} bytes, {} bag(s)",
            safe_contents.len(), bags.len());
        for bag in bags {
            let bag_parts = sequence(bag.value)?;
            trace!("bag parse: {} children, head={:02x?}",
                bag_parts.len(),
                &bag.value[..bag.value.len().min(10)]);
            if bag_parts.len() < 2 {
                continue;
            }
            let bag_id = oid_string(bag_parts[0].value)?;
            trace!("bag: {bag_id}");
            let bag_value = children(&bag_parts[1].value)?.first()?.value;
            match bag_id.as_str() {
                // pkcs8ShroudedKeyBag: EncryptedPrivateKeyInfo
                OID_SHROUDED_KEY_BAG => {
                    let epki = sequence(bag_value)?;
                    if epki.len() < 2 {
                        continue;
                    }
                    key_der = decrypt_pbes2(&epki[0], epki[1].value, password);
                    trace!("shroudedKeyBag decrypt: {}", key_der.is_some());
                }
                // certBag: SEQUENCE { certId, [0] EXPLICIT OCTET STRING }
                OID_CERT_BAG => {
                    let cert_bag = sequence(bag_value)?;
                    if cert_bag.len() < 2
                        || !oid_eq(cert_bag[0].value, OID_X509_CERT_TYPE)
                    {
                        trace!("certBag skipped: children={} id={:?}",
                            cert_bag.len(), cert_bag.first().and_then(|t| oid_string(t.value)));
                        continue;
                    }
                    let wrapped = children(&cert_bag[1].value)?;
                    cert_der = wrapped.first().map(|t| t.value.to_vec());
                    trace!("certBag cert: {} bytes", cert_der.as_ref().map(|c| c.len()).unwrap_or(0));
                }
                _ => {}
            }
        }
    }

    trace!("result: cert={} key={}", cert_der.is_some(), key_der.is_some());
    Some((cert_der?, key_der?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn oid_decoder_handles_known_pbes2_oids() {
        let pbes2 = [0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x05, 0x0d];
        assert_eq!(oid_string(&pbes2).as_deref(), Some(OID_PBES2));
        let aes256 = [0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x01, 0x2a];
        assert_eq!(oid_string(&aes256).as_deref(), Some("2.16.840.1.101.3.4.1.42"));
    }

    #[test]
    fn pbe_password_is_utf16be_with_nul() {
        assert_eq!(pbe_password_bytes("A"), vec![0x00, 0x41, 0x00, 0x00]);
        assert_eq!(pbe_password_bytes("").len(), 2);
    }

    #[test]
    fn reader_rejects_truncated_tlv() {
        assert!(read_tlv(&[0x30, 0x82, 0xff]).is_none());
    }

    /// Known-answer vector produced with pycryptodome: AES-256-CBC + PKCS7.
    #[test]
    fn aes_cbc_decrypt_matches_known_vector() {
        let key = [
            0x8b, 0x92, 0x75, 0x53, 0xec, 0xb4, 0xbb, 0x51, 0xf3, 0x39, 0x07, 0xe0, 0x92, 0xb5,
            0x40, 0x6c, 0xa2, 0x8e, 0x65, 0xe6, 0x53, 0x03, 0xce, 0x78, 0xf3, 0x02, 0x68, 0x43,
            0x15, 0x0e, 0xbf, 0x2c,
        ];
        let iv = [
            0xbf, 0x3f, 0xe0, 0xaa, 0x6d, 0xdb, 0x5c, 0xa4, 0x85, 0x4c, 0x78, 0x4b, 0x6a, 0x39,
            0x4a, 0x36,
        ];
        let ct: Vec<u8> = [
            0x04, 0xba, 0x48, 0x1c, 0x89, 0x23, 0x5c, 0x4d, 0xb8, 0x91, 0x94, 0x62, 0xbd, 0x51,
            0xb3, 0x47,
        ]
        .to_vec();
        let pt = aes_cbc_decrypt("2.16.840.1.101.3.4.1.42", &key, &iv, &ct)
            .expect("known vector must decrypt");
        assert_eq!(
            pt,
            b"ZEROSTORE-OK!".to_vec()
        );
    }
}
