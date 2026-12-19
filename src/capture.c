
#include <stdio.h>
#include <pcap/pcap.h>
#include "capture.h"
#include "parser.h"

int read_pcap_file(const char *filename)
{
    
    if(!filename) return -1;


    char errbuf[PCAP_ERRBUF_SIZE]; // This is to keep the error


    pcap_t *capture = pcap_open_offline(filename, errbuf);


    // 4. Check whether the file opened.
    if(!capture) {
        printf("Error opening PCAP: %s\n", errbuf);
        return -1;
    }


    // 5. Check the file's link-layer type.
    //    For now, support Ethernet captures.
    int type = pcap_datalink(capture); // to get the type of it 

    if(type != DLT_EN10MB){
        printf("Unsupported link-layer type");
        pcap_close(capture);

        return -1;
    }



    struct pcap_pkthdr *packetHeader = NULL; // the info of the packet
    const u_char *packetData = NULL; // the packet bytes

    int final_status = 0;

    
    while(1){
        int result = pcap_next_ex(capture, &packetHeader, &packetData);

        if(result == 1){
            printf("Packet length: %u bytes\n", packetHeader->caplen);

            EthernetHeader ethernet;

            int status = parseEther(packetData, packetHeader->caplen, &ethernet);

        if(status == 1){
            printf("Ethernet packet parsed successfully\n");
            }
        else{
            printf("Failed to parse Ethernet packet\n");

            }
        }
        else if(result == -1){
            printf("Error with reading pcap file\n");
            final_status = -1;
            break;
        }
        else if(result == -2){
            printf("End of the pcap file\n");
            break;
        }
        else{
            printf("Unknown Error need to look ASAP code: %d\n", result);
            final_status = -1;
            break;
        }
    }

    pcap_close(capture);


    return final_status; 
}
