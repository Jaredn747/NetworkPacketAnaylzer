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