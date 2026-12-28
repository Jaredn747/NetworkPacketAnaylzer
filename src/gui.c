#include "raylib.h"
#include "gui.h"
#include "statistics.h"
#include "capture.h"
#include <inttypes.h>



void run_gui(void)
{

    NetworkStats stats = {0};
    char filename[256] = "samples/normal_traffic.pcap";
   read_pcap_file_with_stats(filename, &stats);

    InitWindow(1000, 850, "Network Packet Anaylzer");

    SetTargetFPS(60);

    while (!WindowShouldClose()) {

    if(IsFileDropped()){

        FilePathList files = LoadDroppedFiles();

        if(files.count > 0){
            
            NetworkStats newStats = {0};

            int result = read_pcap_file_with_stats(files.paths[0], &newStats);

            if(result == 0){
                stats = newStats;
            }
        }
        UnloadDroppedFiles(files);
    }

    BeginDrawing();

    ClearBackground(RAYWHITE);

    // To display this btw
    DrawText("Network Packet Analyzer", 50, 40, 30, BLACK);

    // Total Packets
    DrawRectangle(50, 120, 300, 150, LIGHTGRAY);
    DrawText("Total Packets", 70, 145, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.totalPackets), 70, 185, 40, BLACK);

    // Ethernet Packets 
    DrawRectangle(380, 120, 300, 150, LIGHTGRAY);
    DrawText("Ethernet Packets", 400, 145, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.ethernetPackets), 400, 185, 40, BLACK);

    
    // IPv4 Packets
    DrawRectangle(50, 300, 300, 150, LIGHTGRAY);
    DrawText("IPv4 Packets", 70, 325, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.ipv4Packets), 70, 365, 40, BLACK);

    // TCP Packets
    DrawRectangle(380, 300, 300, 150, LIGHTGRAY);
    DrawText("TCP Packets", 400, 325, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.tcpPackets), 400, 365, 40, BLACK);

    // UDP Packets
    DrawRectangle(50, 480, 300, 150, LIGHTGRAY);
    DrawText("UDP Packets", 70, 505, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.udpPackets), 70, 545, 40, BLACK);

    // ICMP Packets
    DrawRectangle(380, 480, 300, 150, LIGHTGRAY);
    DrawText("ICMP Packets", 400, 505, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.icmpPackets), 400, 545, 40, BLACK);

    // Other Packets
    DrawRectangle(50, 660, 300, 150, LIGHTGRAY);
    DrawText("Other Packets", 70, 685, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.otherPackets), 70, 725, 40, BLACK);

    // Invalid Packets
    DrawRectangle(380, 660, 300, 150, LIGHTGRAY);
    DrawText("Invalid Packets", 400, 685, 20, BLACK);
    DrawText(TextFormat("%" PRIu64, stats.invalidPackets), 400, 725, 40, BLACK);


    // Protocol graph
    DrawRectangle(700, 120, 280, 360, LIGHTGRAY);
    DrawText("Protocol Graph", 712, 140, 20, BLACK);

    uint64_t protocolTotal =
        stats.tcpPackets + stats.udpPackets +
        stats.icmpPackets + stats.otherPackets;

    DrawText(TextFormat("TCP: %" PRIu64, stats.tcpPackets),
             712, 180, 18, BLACK);

    DrawText(TextFormat("UDP: %" PRIu64, stats.udpPackets),
             712, 250, 18, BLACK);

    DrawText(TextFormat("ICMP: %" PRIu64, stats.icmpPackets),
             712, 320, 18, BLACK);

    DrawText(TextFormat("Other: %" PRIu64, stats.otherPackets),
             712, 390, 18, BLACK);

             
    if (protocolTotal > 0)
    {
        DrawRectangle(712, 208,

            (int)(220.0 * stats.tcpPackets / protocolTotal),
            18, BLUE);

        DrawRectangle(712, 278,
            (int)(220.0 * stats.udpPackets / protocolTotal),
            18, GREEN);

        DrawRectangle(712, 348,
            (int)(220.0 * stats.icmpPackets / protocolTotal),
            18, PURPLE);

        DrawRectangle(712, 418,
            (int)(220.0 * stats.otherPackets / protocolTotal),
            18, ORANGE);
    }



    EndDrawing();
}
CloseWindow();
}