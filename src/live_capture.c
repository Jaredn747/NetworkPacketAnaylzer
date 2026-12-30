#include <stdio.h>
#include <pcap/pcap.h>

void list_network_interfaces(void)
{
    // Pointer to the list of network interfaces
    pcap_if_t *devices = NULL;

    // Buffer for libpcap error messages
    char errbuf[PCAP_ERRBUF_SIZE];

    int status = pcap_findalldevs(&devices, errbuf);

    if(status == -1){
        printf("%s", errbuf);
        return;
    }
    else if(status == 0){
        printf("Available Network Interfaces:\n");
        pcap_if_t *curr = devices;

        while(curr != NULL){
            printf("%s \n", curr->name);
            curr = curr->next;
        }

        pcap_freealldevs(devices);
    }

}
