
#include <stdio.h>
#include <pcap/pcap.h>
#include "capture.h"
#include "parser.h"
#include "statistics.h"

int read_pcap_file_with_stats(const char *filename, NetworkStats *stats)
{
    
    if(!filename || !stats) return -1;


    char errbuf[PCAP_ERRBUF_SIZE]; // This is to keep the error


    pcap_t *capture = pcap_open_offline(filename, errbuf);


    if(!capture) {
        printf("Error opening PCAP: %s\n", errbuf);
        return -1;
    }


    int type = pcap_datalink(capture); // to get the type of it 

    if(type != DLT_EN10MB){
        printf("Unsupported link-layer type\n");
        pcap_close(capture);

        return -1;
    }



    struct pcap_pkthdr *packetHeader = NULL; // the info of the packet
    const u_char *packetData = NULL; // the packet bytes

    int final_status = 0;

    
    while(1){
        int result = pcap_next_ex(capture, &packetHeader, &packetData);

        if(result == 1){
            printf("Packet length: %u bytes\n\n", packetHeader->caplen);

            stats->totalPackets++;

            EthernetHeader ethernet;

            int status = parseEther(packetData, packetHeader->caplen, &ethernet);

            if(status == 1){
                printf("Ethernet packet parsed successfully\n");

                stats->ethernetPackets++;

                if(ethernet.etherType == 0x800){
                    printf("IPv4 detected\n");
                    IPv4Header iPv4;

                    int ipv4Status = parse_IPV4(packetData + 14, packetHeader->caplen - 14, &iPv4);
                    
                    if(ipv4Status == 1){
                        printf("IPV4 parsed succesfully\n");

                        stats->ipv4Packets++;

                        size_t ipv4HeaderSize = iPv4.ihl * 4; // calculate the header size

                        size_t offset = 14 + ipv4HeaderSize; // where does the TCP, UDP, or ICMP begins

                        if(iPv4.fragmentOffset > 0){
                            printf("Later iPv4 Fragment Detected\n");
                        }
                        else
                        {
                        if(iPv4.protocol == 6){
                            printf("TCP Detected\n");

                            TCPHeader TCP;

                            int tcpStatus = parse_TCP(packetData + offset, 
                               iPv4.length - ipv4HeaderSize, &TCP);

                            if(tcpStatus == 1){
                                printf("TCP Parser is Successful\n");
                                stats->tcpPackets++;
                            }
                            else{
                                printf("TCP Parser is not Successful\n");
                                stats->invalidPackets++;
                            }

                        }
                        else if(iPv4.protocol == 17){
                            printf("UDP Detected\n");

                            UDPHeader UDP;

                            int udpStatus = parse_UDP(packetData + offset, 
                               iPv4.length - ipv4HeaderSize, &UDP);

                            if(udpStatus == 1){
                                printf("UDP Parser is Successful\n");
                                stats->udpPackets++;
                            }
                            else{
                                printf("UDP Parser is not Successful\n");
                                stats->invalidPackets++;
                            }

                        }
                        
                        else if(iPv4.protocol == 1){
                            printf("ICMP Detected\n");

                            ICMPHeader icmp;

                            int icmpStatus = parse_ICMP(packetData + offset, 
                                iPv4.length - ipv4HeaderSize, &icmp);


                            if(icmpStatus == 1){
                                printf("ICMP Parser is Successful\n");
                                stats->icmpPackets++;
                            }
                            else{
                                printf("ICMP Parser is not Successful\n");
                                stats->invalidPackets++;
                            }

                        }
                        else{
                            printf("Other IPv4 protocol: %u\n", iPv4.protocol);
                            stats->otherPackets++;

                        }
                    }
                    }
                    else{
                        printf("There is an error parsing IPV4\n");
                        stats->invalidPackets++;
                    }
                }
                else {
                printf("Not detected IPv4 packet\n");

                }

                }
            else {
                printf("Failed to parse Ethernet packet status: %d\n", status);
                
                stats->invalidPackets++;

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

    printNetworkStats(stats);

    return final_status; 
}

int read_pcap_file(const char *filename)
{
    NetworkStats stats = {0};

    return read_pcap_file_with_stats(filename, &stats);
}
