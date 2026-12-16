#include <assert.h>
#include <stdio.h>
#include "../implementation/xdp/packet_classification.h"

int main(void)
{
    assert(xdp_is_initial_tcp_syn(XDP_TCP_SYN));
    assert(xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_ECE));
    assert(xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_CWR));
    assert(xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_ECE | XDP_TCP_CWR));
    assert(!xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_ACK));
    assert(!xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_FIN));
    assert(!xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_RST));
    assert(!xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_PSH));
    assert(!xdp_is_initial_tcp_syn(XDP_TCP_SYN | XDP_TCP_URG));
    assert(!xdp_is_initial_tcp_syn(XDP_TCP_ACK));
    assert(!xdp_is_initial_tcp_syn(0));

    assert(xdp_is_icmp_echo_request(8, 0));
    assert(!xdp_is_icmp_echo_request(0, 0));  /* Echo reply */
    assert(!xdp_is_icmp_echo_request(3, 4));  /* Fragmentation needed / PMTUD */
    assert(!xdp_is_icmp_echo_request(11, 0)); /* Time exceeded */
    assert(!xdp_is_icmp_echo_request(8, 1));  /* Invalid echo code */

    puts("PASS: TCP SYN and ICMP echo-only classifier cases");
    return 0;
}
