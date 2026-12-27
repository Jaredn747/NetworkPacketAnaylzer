#ifndef CAPTURE_H
#define CAPTURE_H
#include "statistics.h"

// Read packets from a PCAP file.
// Return 0 on success, -1 on failure.

int read_pcap_file(const char *filename);

int read_pcap_file_with_stats(const char *filename, NetworkStats *stats);

#endif
