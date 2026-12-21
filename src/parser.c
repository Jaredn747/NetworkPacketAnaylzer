#include "../include/parser.h"

int parseEther(const uint8_t *data, size_t length, EthernetHeader *header){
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

    return 1; 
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

    uint16_t flagsAndOffset = ((uint16_t)data[6] << 8) | data[7];

    header->fragmentOffset = flagsAndOffset & 0x1FFF;

    header->ttl = data[8];

    header->protocol = data[9];

    for(int i = 0; i < 4; i++){
        header->srcIP[i] = data[12 + i];
    }

    for(int i = 0; i < 4; i++){
        header->destIP[i] = data[16 + i];
    }

    return 1; 
}

// TCP
int parse_TCP(const uint8_t *data, size_t length, TCPHeader *header){
     
    if(!data || !header) return -1;
    if(length < TCP_SIZE) return -1;

    header->srcPort = (data[0] << 8) | data[1];
    header->destPort = (data[2] << 8) | data[3];

    header->sequence = ((uint32_t)data[4] << 24) | (data[5] << 16) | (data[6] << 8) | data[7];
    
    header->acknowledgment = ((uint32_t)data[8] << 24) | (data[9] << 16) | (data[10] << 8) | data[11];

    header->dataOffset = data[12] >> 4;

    if(header->dataOffset < 5){
        return -1;
    }

    size_t header_size = header->dataOffset * 4;

    if(header_size > length) return -1;


    header->flags = data[13];



    return 1;
}


int parse_UDP(const uint8_t *data, size_t length, UDPHeader *header){
    if(!data || !header) return -1;
    if(length < UDP_SIZE) return -1;

    header->srcPort = data[0] << 8 | data[1];

    header->destPort = data[2] << 8 | data[3];

    header->length = data[4] << 8 | data[5];

    if(header->length > length) return -1;
    if(header->length < UDP_SIZE) return -1;

    header->checksum = data[6] << 8 | data[7];

    return 1;

}

int parse_ICMP(const uint8_t *data, size_t length, ICMPHeader *header){

    if(!data || !header) return -1;
    if(length < ICMP_SIZE) return -1;

    header->type = data[0];
    header->code = data [1];

    header->checksum = data[2] << 8 | data[3];

    return 1;

    
}


