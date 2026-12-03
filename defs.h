/*
    dirconShark - An app for dissecting DIRCON messages

    Copyright (C) 2023  Marcelo Mourier  marcelo_mourier@yahoo.com

    This program is free software: you can redistribute it and/or modify
    it under the terms of the GNU General Public License as published by
    the Free Software Foundation, either version 3 of the License, or
    (at your option) any later version.

    This program is distributed in the hope that it will be useful,
    but WITHOUT ANY WARRANTY; without even the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
    GNU General Public License for more details.

    You should have received a copy of the GNU General Public License
    along with this program.  If not, see <https://www.gnu.org/licenses/>.
 */

#pragma once

#ifdef __CYGWIN__
#include "win/ethernet.h"
#include "win/pcap.h"
#else
#include <net/ethernet.h>
#include <pcap/pcap.h>
#endif
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <stdbool.h>

#include "fmtbuf.h"

typedef enum DevId {
    undef = 0,
    client = 1, // controller app (e.g. FulGaz)
    server = 2  // smart trainer (e.g. KICKR)
} DevId;

#define MAX_MATCH_BYTES 16

typedef struct CmdArgs {
    struct in_addr clientAddr;  // network byte-order
    struct in_addr serverAddr;  // network byte-order

    uint16_t chrUuid;           // match the specified characteristic UUID
    bool matchChrUuid;
    bool hexDumpMesg;           // hex dump the entire message
    uint8_t matchBytes[MAX_MATCH_BYTES];
    int matchLen;
    uint32_t dissMsgType;       // match the specified message types
    const char *pcapFile;       // input pcap file
    DevId srcDev;               // device which sent the message
    uint16_t tcpPort;           // network byte-order
} CmdArgs;

typedef struct SrcDevCtx {
    struct timeval ts;                  // timestamp from the first fragment
    uint32_t mesgBuf[128];              // DIRCON message buffer
    int currBytes;                      // current number of bytes in mesgBuf
    int totalBytes;                     // total number of bytes needed
    uint8_t lastReqSeqNum;              // seq # of the last request message sent
} SrcDevCtx;

typedef struct PktInfo {
    const struct pcap_pkthdr *pktHdr;   // PCAP API packet header
    const struct ether_header *ethPkt;  // ethernet packet being processed
    const struct ip *ipPkt;             // IPv4 packet being processed
    const struct tcphdr *tcpPkt;        // TCP packet being processed
    int ptkNum;                         // sequential packet number in the capture
    DevId srcDev;                       // source device which sent the message
    DevId dstDev;                       // destination device which received the message

    struct timeval baseTime;            // timestamp of the first packet

    SrcDevCtx srcDevCtx[3];             // [1] = client context, [2] = server context
} PktInfo;

// Convert a bit number 'n' to its corresponding hex bit mask
#define bitMask(n)  (0x01U << (n))

// True when bit number 'n' is set in the given bit mask
#define bitTest(n, mask)    (!!((mask) & bitMask(n)))

// Return the minimum of the two integers 'a' and 'b'
static __inline__ int min(int a, int b) { return (a <= b) ? a : b; }

// buffer used to hold the dissected data
extern FmtBuf *fmtBuf;
