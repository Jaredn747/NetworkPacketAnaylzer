#include <stdio.h>
#include <stdint.h>
#include "parser.h"

int main(void){
    
    // Ethernet test
    uint8_t packet[] = {
        0x00, 0x11, 0x22, 0x33, 0x44, 0x55,
        0x66, 0x77, 0x88, 0x99, 0xAA, 0xBB,
        0x08, 0x00
    };

    EthernetHeader header = {0};

    int result = ParseEther(packet, sizeof(packet), &header);


    printf("\n-----Ethernet Test-----\n");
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

    // Failed test cases

    printf("\n-----Failed Ethernet Test Cases-----\n");

    int result2 = ParseEther(packet, 13, &header);

    if(result2 == -1){
        printf("Passed Short Packet\n");
    }
    
    // End of Test

    // IPV4 test

    //  IPv4 TEST 

    uint8_t ipPacket[] = {
        0x45, 0x00, 0x00, 0x14,
        0x00, 0x00, 0x00, 0x00,
        0x40, 0x11, 0x00, 0x00,
        192, 168, 1, 10,
        8, 8, 8, 8
    };

    IPv4Header ipHeader = {0};

    int resultIP = parse_IPV4(
        ipPacket,
        sizeof(ipPacket),
        &ipHeader
    );

    // Test 1: Check if parsing succeeded.

        printf("\n-----IPv4 Test-----\n");

    if (resultIP == 0) {
        printf("IPv4 Parsing: PASS\n");
    } else {
        printf("IPv4 Parsing: FAIL\n");
    }

    // Test 2: Check IPv4 version.
    if(ipHeader.version == 4){
        printf("Version Passed\n");
    }
    else{
        printf("Version Failed\n");
    }


    // Test 3: Check IHL.
    if(ipHeader.ihl == 5){ 
        printf("IHL Passed\n");
    }
    else{
        printf("IHL Failed\n");
    }


    // Test 4: Check total length.
    if(ipHeader.length == 20){ 
        printf("Passed: Length is at the min\n");
    }
    else{
        printf("Failed: Length is at not the min\n");
    }


    // Test 5: Check TTL.
    if(ipHeader.ttl == 64){ 
        printf("Passed TTL\n");
    }
    else{
        printf("Failed TTL\n");
    }

    // Test 6: Check protocol.
        if(ipHeader.protocol == 17){ 
        printf("Passed Protocol\n");
    }
    else{
        printf("Failed Protocol\n");
    }


    // Test 7: Check source IP.
    if (ipHeader.srcIP[0] == 192 &&
    ipHeader.srcIP[1] == 168 &&
    ipHeader.srcIP[2] == 1 &&
    ipHeader.srcIP[3] == 10) {

    printf("Source IP: PASS\n");

    } else {   
    printf("Source IP: FAIL\n");
}


    // Test 8: Check destination IP.
    if (ipHeader.destIP[0] == 8 &&
    ipHeader.destIP[1] == 8 &&
    ipHeader.destIP[2] == 8 &&
    ipHeader.destIP[3] == 8) {

    printf("Destination IP: PASS\n");

    } else {
    printf("Destination IP: FAIL\n");
}


    // Failed IPv4 TESTS 

    int resultShort = parse_IPV4(ipPacket, 19, &ipHeader);
    printf("\n-----Failed IPV4 Test Cases-----\n ");

    if (resultShort == -1) {
        printf("Short Packet: PASS\n");
    } else {
        printf("Short Packet: FAIL\n");
    }
    
    // TCP Tests
    
    uint8_t tcpPacket[] = {
        0x1F, 0x90, 0x01, 0xBB,
        0x00, 0x00, 0x00, 0x01,
        0x00, 0x00, 0x00, 0x02,
        0x50, 0x12, 0x20, 0x00,
        0x00, 0x00, 0x00, 0x00
    };


    TCPHeader tcpHeader = {0};

    printf("\n-----TCP Tests-----");

    int resultTcp = parse_TCP(tcpPacket, sizeof(tcpPacket), &tcpHeader);
    
    if(resultTcp == 0) printf("\nPassed!\n");

    if(tcpHeader.srcPort == 8080) {
        printf("Passed srcPort\n");
    }
    else{
        printf("Failed srcPort\n");
    }

    if(tcpHeader.destPort == 443){
         printf("Passed destPort\n");
    }
    else{
        printf("Failed destPort\n");
    }
    if(tcpHeader.sequence == 1){
         printf("Passed sequence\n");
    }
    else{
        printf("Failed sequence\n");
    }

    if(tcpHeader.acknowledgment == 2){
         printf("Passed acknowledgment\n");
    }
    else{
        printf("Failed acknowledgment\n");
    }

    if(tcpHeader.dataOffset == 5){
         printf("Passed dataOffset\n");
    }
    else{
        printf("Failed dataOffset\n");
    }

    if(tcpHeader.flags == 0x12){
         printf("Passed Flags\n");
    }
    else{
        printf("Failed Flags\n");
    }



    return 0;

}