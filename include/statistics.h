#ifndef STATISTICS_H
#define STATISTICS_H

#include <stdint.h>

typedef struct {

    uint64_t totalPackets;
    uint64_t ethernetPackets;
    uint64_t ipv4Packets;
    uint64_t tcpPackets;
    uint64_t udpPackets;
    uint64_t icmpPackets;
    uint64_t otherPackets;
    uint64_t invalidPackets;

} NetworkStats;

void printNetworkStats(const NetworkStats *stats);

#endif
