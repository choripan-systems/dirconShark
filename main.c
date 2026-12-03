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

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "defs.h"
#include "dircon.h"

#ifdef __CYGWIN__
// Include the minimalistic pcap API
#include "win/fmtutils.c"
#include "win/pcap.c"
#include "win/savefile.c"
#include "win/sf-pcap.c"
#endif

const uint16_t DIRCON_TCP_PORT = 36866;
const int PROG_VER_MAJOR = 1;
const int PROG_VER_MINOR = 5;

FmtBuf *fmtBuf = NULL;

static const char *help =
        "SYNTAX:\n"
        "    dirconShark [OPTIONS] <pcap-file>\n"
        "\n"
        "    Dissect the Direct Connect (DIRCON) messages exchanged between a\n"
        "    controller app (client) and a smart indoor trainer (server).\n"
        "\n"
        "OPTIONS:\n"
        "    --chr-uuid <uuid>\n"
        "         Show only DIRCON messages that match the specified 16-bit UUID.\n"
        "    --client-addr <addr>\n"
        "        Specifies the IPv4 address of the client device: i.e. the controller\n"
        "        app (FulGaz, Zwift, etc)\n"
        "    --help\n"
        "        Show this help and exit.\n"
        "    --hex-dump\n"
        "        Include a hex dump of the entire DIRCON message, in addition to the\n"
        "        human-readable dissection.\n"
        "    --msg-type <bitmask>\n"
        "        Show only DIRCON messages that match the specified message types:\n"
        "          0x02 - Discover Services\n"
        "          0x04 - Discover Characteristics\n"
        "          0x08 - Read Characteristic\n"
        "          0x10 - Write Characteristic\n"
        "          0x20 - Enable Characteristic Notifications\n"
        "          0x40 - Unsolicited Characteristic Notification\n"
        "    --server-addr <addr>\n"
        "        Specifies the IPv4 address of the server device: i.e. the smart\n"
        "        trainer (KICKR, etc)\n"
        "    --src-dev {client | server}\n"
        "        Process only DIRCON messages sent by the specified device.\n"
        "    --tcp-port <num>\n"
        "        Specifies the TCP port used by DIRCON. Default is 36866.\n"
        "    --version\n"
        "        Show version information and exit.\n"
        "\n"
        "BUGS:\n"
        "    Report bugs and enhancement requests to: marcelo_mourier@yahoo.com\n";

static int charToHex(int c)
{
    if (isdigit(c))
        return (c - '0');
    else if (isxdigit(c))
        return (tolower(c) - 'a' + 0x0a);

    return -1;
}

static int hexStrToBytes(const char *str, uint8_t *pBuf, int bufLen)
{
    int strLen = strlen(str);
    int numBytes;

    if (strLen % 2)
        return -1;

    if ((numBytes = strLen / 2) > bufLen)
        return -1;

    for (int n = 0; n < numBytes; n++) {
        int low, high;

        if ((high = charToHex(*str++)) < 0)
            return -1;
        if ((low = charToHex(*str++)) < 0)
            return -1;

        *pBuf++ = (high << 4) | low;
    }

    return numBytes;
}

static int parseCmdArgs(int argc, char **argv, CmdArgs *pArgs)
{
    int numArgs, n;

    pArgs->tcpPort = htons(DIRCON_TCP_PORT);

    for (n = 1, numArgs = argc - 1; n <= numArgs; n++) {
        const char *arg;
        const char *val;

        arg = argv[n];

        if (strcmp(arg, "--chr-uuid") == 0) {
            val = argv[++n];
            if (sscanf(val, "%04hx", &pArgs->chrUuid) != 1) {
                fprintf(stderr, "Invalid option: %s %s\n", arg, val);
                return -1;
            }
            pArgs->matchChrUuid = true;
        } else if (strcmp(arg, "--help") == 0) {
            fprintf(stdout, "%s\n", help);
            exit(0);
        } else if (strcmp(arg, "--hex-dump") == 0) {
            pArgs->hexDumpMesg = true;
        } else if (strcmp(arg, "--client-addr") == 0) {
            val = argv[++n];
            if (inet_pton(AF_INET, val, &pArgs->clientAddr) != 1) {
                fprintf(stderr, "Invalid option: %s %s\n", arg, val);
                return -1;
            }
        } else if (strcmp(arg, "--server-addr") == 0) {
            val = argv[++n];
            if (inet_pton(AF_INET, val, &pArgs->serverAddr) != 1) {
                fprintf(stderr, "Invalid option: %s %s\n", arg, val);
                return -1;
            }
        } else if (strcmp(arg, "--match") == 0) {
            val = argv[++n];
            if ((pArgs->matchLen = hexStrToBytes(val, pArgs->matchBytes, sizeof (pArgs->matchBytes))) < 0) {
                fprintf(stderr, "Invalid option: %s %s\n", arg, val);
                return -1;
            }
        } else if (strcmp(arg, "--msg-type") == 0) {
            val = argv[++n];
            if (sscanf(val, "%x", &pArgs->dissMsgType) != 1) {
                fprintf(stderr, "Invalid option: %s %s\n", arg, val);
                return -1;
            }
        } else if (strcmp(arg, "--src-dev") == 0) {
            val = argv[++n];
            if (strcmp(val, "client") == 0) {
                pArgs->srcDev = client;
            } else if (strcmp(val, "server") == 0) {
                pArgs->srcDev = server;
            } else {
                fprintf(stderr, "Invalid option: %s %s\n", arg, val);
                return -1;
            }
        } else if (strcmp(arg, "--tcp-port") == 0) {
            val = argv[++n];
            if ((sscanf(val, "%hd", &pArgs->tcpPort) != 1) ||
                (pArgs->tcpPort < 1024) ||
                (pArgs->tcpPort > 65535)) {
                fprintf(stderr, "Invalid option: %s %s\n", arg, val);
                return -1;
            }
            pArgs->tcpPort = htons(pArgs->tcpPort);
        } else if (strcmp(arg, "--version") == 0) {
            fprintf(stdout, "Program version %d.%d built on %s %s\n", PROG_VER_MAJOR, PROG_VER_MINOR, __DATE__, __TIME__);
            exit(0);
        } else if (n == numArgs) {
            // The last argument is the pcap file
            pArgs->pcapFile = argv[argc - 1];
        } else {
            fprintf(stderr, "Invalid option: %s\nUse --help for the list of supported options.\n", arg);
            return -1;
        }
    }

    if (pArgs->clientAddr.s_addr == 0) {
        fprintf(stderr, "Missing mandatory argument: --client-addr\n");
        return -1;
    }

    if (pArgs->serverAddr.s_addr == 0) {
        fprintf(stderr, "Missing mandatory argument: --server-addr\n");
        return -1;
    }

    return 0;
}

static int procDirconPkt(const CmdArgs *pArgs, PktInfo *pInfo, const DirconMesg *pMesg, int dirconLen)
{
    // Figure out the source and destination devices of
    // this DIRCON message.
    pInfo->srcDev = (pInfo->ipPkt->ip_src.s_addr == pArgs->clientAddr.s_addr) ? client : server;
    pInfo->dstDev = (pInfo->ipPkt->ip_dst.s_addr == pArgs->clientAddr.s_addr) ? client : server;

    if ((pArgs->srcDev != undef) && (pInfo->srcDev != pArgs->srcDev)) {
        // Wrong source device!
        return -1;
    }

    while (dirconLen > 0) {
        struct timeval ts = pInfo->pktHdr->ts;
        SrcDevCtx *srcDevCtx = &pInfo->srcDevCtx[pInfo->srcDev];
        bool moreData = false;

        // Some apps and trainers may split up a single DIRCON
        // message into two TCP packets, with the first packet
        // usually carrying the fixed DIRCON message header and
        // the next packet carrying the variable-length message
        // data. Here we detect and handle this condition...

        if (srcDevCtx->currBytes != 0) {
            // We have a partial DIRCOM message ...
            int missBytes = srcDevCtx->totalBytes - srcDevCtx->currBytes;
            int addBytes = min(missBytes, dirconLen);
            memcpy(((uint8_t *) srcDevCtx->mesgBuf + srcDevCtx->currBytes), pMesg, addBytes);
            srcDevCtx->currBytes += addBytes;
            if (srcDevCtx->currBytes < srcDevCtx->totalBytes) {
                // We are still missing some bytes...
                return 0;
            } else {
                // We have a whole message! Use the saved timestamp
                // and set the DIRCON message pointer to point to
                // the reassembly buffer...
                //ts = srcDevCtx->ts;
                pMesg = (DirconMesg *) srcDevCtx->mesgBuf;
                srcDevCtx->currBytes = 0;
            }
        } else {
            // This is a new DIRCOM message...
            int mesgLen = ntohs(pMesg->dataLen);

            srcDevCtx->totalBytes = (sizeof (DirconMesg) + mesgLen);

            if (dirconLen < srcDevCtx->totalBytes) {
                // The new message is fragmented...
                srcDevCtx->ts = pInfo->pktHdr->ts;
                memcpy(srcDevCtx->mesgBuf, pMesg, dirconLen);
                srcDevCtx->currBytes = dirconLen;
                return 0;
            } else if (dirconLen > srcDevCtx->totalBytes) {
                // We have multiple messages...
                moreData = true;
            }
        }

        // If a message type filter was specified, skip messages
        // that don't match it...
        if ((pArgs->dissMsgType == 0) || (pArgs->dissMsgType & (0x01 << pMesg->msgType ))) {
            dirconDumpMesg(pArgs, pInfo, &ts, pMesg, ntohs(pMesg->dataLen));
        }

        if (moreData) {
            pMesg = (DirconMesg *) ((uintptr_t) pMesg + srcDevCtx->totalBytes);
        }

        dirconLen -= srcDevCtx->totalBytes;
    }

    return 0;
}

static int procTcpPkt(const CmdArgs *pArgs, PktInfo *pInfo, const struct tcphdr *pTcp, int tcpLen)
{
    int tcpHdrLen;
    int dirconLen;

    if ((pTcp->th_sport != pArgs->tcpPort) &&
        (pTcp->th_dport != pArgs->tcpPort)) {
        // Not a DIRCON packet
        return -1;
    }

    tcpHdrLen = (pTcp->th_off * 4);
    dirconLen = tcpLen - tcpHdrLen;

    if (dirconLen < sizeof (DirconMesg)) {
        // Likely just a TCP ACK?
        return -1;
    }

    pInfo->tcpPkt = pTcp;

    return procDirconPkt(pArgs, pInfo, (const DirconMesg *) ((uintptr_t) pTcp + tcpHdrLen), dirconLen);
}

static int procIpv4Pkt(const CmdArgs *pArgs, PktInfo *pInfo, const struct ip *pIp)
{
    int ipHdrLen;
    int tcpLen;

    if ((pIp->ip_src.s_addr != pArgs->clientAddr.s_addr) &&
        (pIp->ip_src.s_addr != pArgs->serverAddr.s_addr)) {
        // This packet was not sourced by neither the client
        // nor the server...
        return -1;
    }

    if ((pIp->ip_dst.s_addr != pArgs->clientAddr.s_addr) &&
        (pIp->ip_dst.s_addr != pArgs->serverAddr.s_addr)) {
        // This packet was not destined to neither the client
        // nor the server...
        return -1;
    }

    if (pIp->ip_p != IPPROTO_TCP) {
        // Not TCP
        return -1;
    }

    pInfo->ipPkt = pIp;
    ipHdrLen = (pIp->ip_hl * 4);
    tcpLen = ntohs(pIp->ip_len) - ipHdrLen;

    return procTcpPkt(pArgs, pInfo, (const struct tcphdr *) ((uintptr_t) pIp + ipHdrLen), tcpLen);
}

int main(int argc, char *argv[])
{
    CmdArgs cmdArgs = {{0}};
    PktInfo pktInfo = {0};
    pcap_t *pcap;
    char errBuf[PCAP_ERRBUF_SIZE];
    struct pcap_pkthdr *pHdr;
    const uint8_t *pData;
    int s = 0;

    // Allocate the buffer used to hold the dissected
    // message data.
    if ((fmtBuf = fmtBufNew(2048)) == NULL) {
        fprintf(stderr, "ERROR: Failed to alloc fmtBuf! (%s)\n", strerror(errno));
        return -1;
    }

    if (parseCmdArgs(argc, argv, &cmdArgs) != 0) {
        return -1;
    }

    if ((pcap = pcap_open_offline(cmdArgs.pcapFile, errBuf)) == NULL) {
        fprintf(stderr, "ERROR: %s\n", errBuf);
        return -1;
    }

    while ((s = pcap_next_ex(pcap, &pHdr, &pData)) == 1) {
        const struct ether_header *pEth = (struct ether_header *) pData;

        pktInfo.ptkNum++;

        if (pktInfo.baseTime.tv_sec == 0) {
            // Set the baseline time
            pktInfo.baseTime = pHdr->ts;
        }

        if (ntohs(pEth->ether_type) != ETHERTYPE_IP)
            continue;

        pktInfo.pktHdr = pHdr;
        pktInfo.ethPkt = (struct ether_header *) pData;
        pktInfo.ipPkt = NULL;
        pktInfo.tcpPkt = NULL;

        procIpv4Pkt(&cmdArgs, &pktInfo, (const struct ip *) (pEth+1));
    }

    return 0;
}

