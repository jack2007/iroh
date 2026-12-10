#![no_main]

use iroh_base::SecretKey;
use iroh_relay::protos::udp::{
    DATA_HEADER_LEN, UdpBindAck, UdpBindChallenge, UdpBindConfirm, UdpBindReq, UdpDataHeader,
    UdpPing, UdpPong, peek_header, rewrite_data_header_in_place,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let key = [0x42u8; 32];

    let _ = peek_header(data);

    if let Ok((hdr, payload)) = UdpDataHeader::decode(data) {
        let reencoded = hdr.encode_packet(payload);
        assert_eq!(reencoded.len(), DATA_HEADER_LEN + payload.len());
        let mut rewritten = reencoded.to_vec();
        let _ = rewrite_data_header_in_place(&mut rewritten, hdr.session_id, &hdr.endpoint_id, false);
        let _ = rewrite_data_header_in_place(&mut rewritten, hdr.session_id, &hdr.endpoint_id, true);
    }

    if let Ok(req) = UdpBindReq::decode_and_verify(data, &key) {
        assert_eq!(&req.encode(&key), data);
    }
    if let Ok(chal) = UdpBindChallenge::decode_and_verify(data, &key) {
        assert_eq!(&chal.encode(&key), data);
    }
    if let Ok(conf) = UdpBindConfirm::decode_and_verify(data, &key) {
        assert_eq!(&conf.encode(&key), data);
    }
    if let Ok(ack) = UdpBindAck::decode_and_verify(data, &key) {
        assert_eq!(&ack.encode(&key), data);
    }
    if let Ok(ping) = UdpPing::decode_and_verify(data, &key) {
        assert_eq!(&ping.encode(&key), data);
    }
    if let Ok(pong) = UdpPong::decode_and_verify(data, &key) {
        assert_eq!(&pong.encode(&key), data);
    }

    static TEST_EP: std::sync::OnceLock<iroh_base::EndpointId> = std::sync::OnceLock::new();
    let ep = *TEST_EP.get_or_init(|| SecretKey::from_bytes(&key).public());
    let mut scratch = data.to_vec();
    let _ = rewrite_data_header_in_place(&mut scratch, 0x1122_3344, &ep, false);
    let mut scratch_ce = data.to_vec();
    let _ = rewrite_data_header_in_place(&mut scratch_ce, 0x1122_3344, &ep, true);

    // Structured valid-MAC / valid-prefix exercise derived from fuzzer bytes to hit deep decode paths.
    if data.len() >= 16 {
        let flags = u16::from_be_bytes([data[0], data[1]]);
        let sid = u32::from_be_bytes([data[2], data[3], data[4], data[5]]);
        let n1 = u64::from_be_bytes([
            data[6], data[7], data[8], data[9], data[10], data[11], data[12], data[13],
        ]);
        let n2 = u64::from_be_bytes([
            data[14], data[15], data[0], data[1], data[2], data[3], data[4], data[5],
        ]);

        let mut req = UdpBindReq {
            flags,
            session_id: sid,
            client_nonce: n1,
        }
        .encode(&key);
        assert!(UdpBindReq::decode_and_verify(&req, &key).is_ok());
        req[(data[0] as usize) % req.len()] ^= data[1].max(1);
        let _ = UdpBindReq::decode_and_verify(&req, &key);

        let mut chal = UdpBindChallenge {
            flags,
            session_id: sid,
            echo_client_nonce: n1,
            server_token: n2,
        }
        .encode(&key);
        assert!(UdpBindChallenge::decode_and_verify(&chal, &key).is_ok());
        chal[(data[2] as usize) % chal.len()] ^= data[3].max(1);
        let _ = UdpBindChallenge::decode_and_verify(&chal, &key);

        let mut conf = UdpBindConfirm {
            flags,
            session_id: sid,
            server_token: n2,
        }
        .encode(&key);
        assert!(UdpBindConfirm::decode_and_verify(&conf, &key).is_ok());
        conf[(data[4] as usize) % conf.len()] ^= data[5].max(1);
        let _ = UdpBindConfirm::decode_and_verify(&conf, &key);

        let mut ack = UdpBindAck {
            flags,
            session_id: sid,
            echo_token: n2,
        }
        .encode(&key);
        assert!(UdpBindAck::decode_and_verify(&ack, &key).is_ok());
        ack[(data[6] as usize) % ack.len()] ^= data[7].max(1);
        let _ = UdpBindAck::decode_and_verify(&ack, &key);

        let mut ping = UdpPing {
            flags,
            session_id: sid,
            ping_id: n1,
        }
        .encode(&key);
        assert!(UdpPing::decode_and_verify(&ping, &key).is_ok());
        ping[(data[8] as usize) % ping.len()] ^= data[9].max(1);
        let _ = UdpPing::decode_and_verify(&ping, &key);

        let mut pong = UdpPong {
            flags,
            session_id: sid,
            ping_id: n1,
        }
        .encode(&key);
        assert!(UdpPong::decode_and_verify(&pong, &key).is_ok());
        pong[(data[10] as usize) % pong.len()] ^= data[11].max(1);
        let _ = UdpPong::decode_and_verify(&pong, &key);

        let mut wire = UdpDataHeader {
            ecn: None,
            flags: data[12],
            session_id: sid,
            endpoint_id: ep,
        }
        .encode_packet(&data[13..])
        .to_vec();
        wire[2] = data[13];
        let _ = UdpDataHeader::decode(&wire);
        let _ = rewrite_data_header_in_place(&mut wire, sid.wrapping_add(1), &ep, (data[14] & 1) != 0);
    }
});
