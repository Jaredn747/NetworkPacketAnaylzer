#include <stdio.h>
#include <inttypes.h>
#include "statistics.h"

void printNetworkStats(const NetworkStats *stats)
{
    if(!stats) return;

    printf("Total Packets: %" PRIu64 "\n", stats->totalPackets);
    printf("Total Ethernet Packets: %" PRIu64 "\n", stats->ethernetPackets);
    printf("Total IPv4 Packets: %" PRIu64 "\n", stats->ipv4Packets);
    printf("Total TCP Packets: %" PRIu64 "\n", stats->tcpPackets);
    printf("Total UDP Packets: %" PRIu64 "\n", stats->udpPackets);
    printf("Total ICMP Packets: %" PRIu64 "\n", stats->icmpPackets);
    printf("Total Other Packets: %" PRIu64 "\n", stats->otherPackets);
    printf("Total Invalid Packets: %" PRIu64 "\n", stats->invalidPackets);

    

}
