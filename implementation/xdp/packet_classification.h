#ifndef XDP_PACKET_CLASSIFICATION_H
#define XDP_PACKET_CLASSIFICATION_H

/*
 * Shared, dependency-free classification rules.
 * TCP flags are the wire-format low byte at offset 13 of the TCP header.
 * Flags SYN+ECE/CWR are allowed; FIN/RST/PSH/URG/ACK are not.
 * This deliberately excludes the NS/AE bit from the allowed low-byte flags;
 * higher header flags must be audited separately if supported.
 */
#define XDP_TCP_FIN 0x01u
#define XDP_TCP_SYN 0x02u
#define XDP_TCP_RST 0x04u
#define XDP_TCP_PSH 0x08u
#define XDP_TCP_ACK 0x10u
#define XDP_TCP_URG 0x20u
#define XDP_TCP_ECE 0x40u
#define XDP_TCP_CWR 0x80u
#define XDP_TCP_ALLOWED (XDP_TCP_SYN | XDP_TCP_ECE | XDP_TCP_CWR)

static inline int xdp_is_initial_tcp_syn(unsigned char flags)
{
    return (flags & XDP_TCP_SYN) != 0 &&
           (flags & (unsigned char)~XDP_TCP_ALLOWED) == 0;
}

/* ICMP echo request (RFC 792): type 8, code 0. */
static inline int xdp_is_icmp_echo_request(unsigned char type, unsigned char code)
{
    return type == 8u && code == 0u;
}
#endif
