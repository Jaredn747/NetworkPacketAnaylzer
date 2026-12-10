#include "../include/parser.h"

int ParseEther(const uint8_t *data, size_t length, EthernetHeader *header){
    // if the packet is good?
    if(!data || !header) return -1;

    if(length < BUF_SIZE) return -1;

    for(int i = 0; i < 6; i++){
        header->dest[i] = data[i];
    }
    
    for(int i = 0; i < 6; i++){
        header->src[i] = data[i + 6];
    }

    header->etherType = ((data[12] << 8) | data[13]);

    return 0; 
}

int parse_IPV4(const uint8_t *data, size_t length, IPv4Header *header){
     
    
    if(!data || !header) return -1;

    if(length < IPV4_SIZE) return -1;

    header->version = data[0] >> 4;
    header->ihl = data[0] & 0x0F; 

    if(header->version != 4 || header->ihl < 5) return -1;

    uint16_t newLength = (data[2] << 8 )| data[3]; // claimed to have

    size_t headerSize = header->ihl * 4; // the size of the header

    if(headerSize > length) return -1; // the recieve bytes cannot be bigger

    if(headerSize > newLength) return -1;

    if(newLength > length) return -1; // 

    header->length = newLength;

    header->ttl = data[8];

    header->protocol = data[9];

    for(int i = 0; i < 4; i++){
        header->srcIP[i] = data[12 + i];
    }

    for(int i = 0; i < 4; i++){
        header->destIP[i] = data[16 + i];
    }

    return 0; // this is temp atm
}

// TCP
int parse_TCP(const uint8_t *data, size_t length, TCPHeader *header){
     
    if(!data || !header) return -1;


}

