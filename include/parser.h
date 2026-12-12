#ifndef PARSER_H
#define PARSER_H
#include <stdint.h>
#include <stddef.h>
#define BUF_SIZE 14
#define IPV4_SIZE 20 // this is the minimum for size
#define TCP_SIZE 20 // minimun size for it


// Ethernet Parser..
typedef struct
{
    uint8_t src[6]; // 6 bytes
    uint8_t dest[6]; //  6 bytes
    uint16_t etherType; // 2 bytes
} EthernetHeader;

// IPv4 Parser

typedef struct
{
    uint8_t version; 
    uint8_t ihl;
    uint16_t length; 
    uint8_t ttl;
    uint8_t protocol;
    uint8_t srcIP[4];
    uint8_t destIP[4];
    
} IPv4Header;

// TCP Parser
typedef struct{
    uint16_t srcPort; // this is 0-1 bytes............
    uint16_t destPort; // 2-3
    uint32_t sequence; // 4-7
    uint32_t acknowledgment; // 8-11
    uint8_t dataOffset;
    uint8_t flags;
    
} TCPHeader;

// Ethernet
int ParseEther(const uint8_t *data, size_t length, EthernetHeader *header);

// IPV4
int parse_IPV4(const uint8_t *data, size_t length, IPv4Header *header);

// TCP
int parse_TCP(const uint8_t *data, size_t length, TCPHeader *header);

#endif