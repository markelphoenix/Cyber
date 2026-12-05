# Zeek v9.0.2+ Feed A passive wire PQC KEM extractor (ADR 0008 Section 1).
# NOTE: X25519MLKEM768 (0x11EC) embeds a 1,216 B raw key share (1,184 B ML-KEM-768 +
# 32 B X25519), so TLS 1.3 ClientHello routinely spans multiple TCP segments (>1,460 B MSS).
# Run Zeek with snaplen >= 65535 (`-C` only in test pcaps) and full TCP stream reassembly enabled.
# TLS 1.3 Certificate / CertificateVerify remain encrypted on wire (RFC 8446 Section 4.4.2).

@load base/protocols/ssl

module AegisPqc;

export {
    redef record SSL::Info += {
        pqc_offered_groups: vector of count &optional &log;
        pqc_negotiated_group: count &optional &log;
        pqc_hybrid_mlkem768: bool &default=F &log;
    };

    const GROUP_X25519MLKEM768: count = 0x11EC;
}

event ssl_extension_key_share(c: connection, is_client: bool, curves: index_vec) {
    if ( ! c?$ssl )
        return;

    if ( is_client ) {
        c$ssl$pqc_offered_groups = vector();
        for ( i in curves ) {
            c$ssl$pqc_offered_groups += curves[i];
        }
    } else if ( |curves| > 0 ) {
        c$ssl$pqc_negotiated_group = curves[0];
        if ( curves[0] == GROUP_X25519MLKEM768 ) {
            c$ssl$pqc_hybrid_mlkem768 = T;
        }
    }
}
