#include <stdio.h>
#include <stdint.h>
#include "parser.h"

int main(void){
    
    // this is the Ethernet test
    uint8_t packet[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0x08, 0x00
    };

    EthernetHeader header = {0};

    int result = ParseEther(packet, sizeof(packet), &header);

    if(result != -1){

        printf("MAC dest address: ");
        for(int i = 0; i < 6; i++){
            printf("%02X:", header.dest[i]);
        }
        printf("\nPassed\n");
    }

    if(result != -1){

        printf("MAC src address: ");
        for(int i = 0; i < 6; i++){
            printf("%02X:", header.src[i]);
        }
        printf("\nPassed\n");
    }


    if(result != -1){
        printf("%04X", header.etherType);
        printf("\nPassed\n");
    }

    
    int result2 = ParseEther(packet, 13, &header);

    if(result2 == -1){
        printf("Passed Failed Cases");
    }
    
    // End of Test
    return 0;

}