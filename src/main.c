#include <stdio.h>
#include <stdint.h>
#include "../include/parser.h"
#include "live_capture.h"

int main(void)
{
    printf("Network Packet Analyzer...\n");

    list_network_interfaces();

    return 0;
}
