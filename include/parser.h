#ifndef PARSER_H
#define PARSER_H
#include <stdint.h>
#include <stddef.h>
#define BUF_SIZE 14

typedef struct
{
    uint8_t src[6]; // 6 bytes
    uint8_t dest[6]; //  6 bytes
    uint16_t etherType; // 2 bytes
} EthernetHeader;

int ParseEther(const uint8_t *data, size_t length, EthernetHeader *header);


#endif