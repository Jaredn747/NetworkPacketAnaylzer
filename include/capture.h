
#ifndef CAPTURE_H
#define CAPTURE_H

// Read packets from a PCAP file.
// Return 0 on success, -1 on failure.

int read_pcap_file(const char *filename);

#endif
