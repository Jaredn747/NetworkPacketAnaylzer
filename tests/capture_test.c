
#include <stdio.h>
#include "capture.h"

int main(void)
{

    const char *files[] = {
        // Normal packet tests
    "samples/normal_traffic.pcap",
    "samples/non_ipv4_arp.pcap",
    "samples/ethernet_padding_tcp.pcap",
    "samples/ipv4_options_tcp.pcap",
    "samples/empty_capture.pcap",

    // Truncated packet tests
    "samples/truncated_ethernet.pcap",
    "samples/truncated_ipv4.pcap",
    "samples/truncated_tcp.pcap",
    "samples/truncated_udp.pcap",
    "samples/truncated_icmp.pcap",

    // Invalid header tests
    "samples/invalid_ipv4_version.pcap",
    "samples/invalid_ipv4_length.pcap",
    "samples/invalid_tcp_offset.pcap",
    "samples/invalid_udp_length.pcap",

    // Unsupported format
    "samples/unsupported_link_type.pcap",

    // Advanced fragmentation test
    "samples/fragment_noninitial_advanced.pcap",

    // Your three earlier test files
    "samples/test_capture.pcap",
    "samples/test_invalid_ipv4.pcap",
    "samples/test_truncated_ethernet.pcap"
    };

    size_t total = sizeof(files) / sizeof(files[0]);

    for(size_t i = 0; i < total; i++){

        printf("-----File: %s -----\n", files[i]);

        int status = read_pcap_file(files[i]);

        printf("Final file status: %d\n\n", status);

    }


    return 0;
}
