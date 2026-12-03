#include <limits.h> /* for INT_MAX */

#include "pcap-int.h"

#include "sf-pcap.h"
#include "sf-pcapng.h"
//#include "pcap-common.h"

static pcap_t *(*check_headers[])(const uint8_t *, FILE *, u_int, char *, int *) = {
    pcap_check_header,
    pcap_ng_check_header
};

#define N_FILE_TYPES    (sizeof check_headers / sizeof check_headers[0])

pcap_t *pcap_fopen_offline_with_tstamp_precision(FILE *fp, u_int precision, char *errbuf)
{
    pcap_t *p;
    uint8_t magic[4];
    size_t amt_read;
    u_int i;
    int err;

    /*
     * Fail if we were passed a NULL fp.
     *
     * That shouldn't happen if we're opening with a path name, but
     * it could happen if buggy code is opening with a FILE * and
     * didn't bother to make sure the FILE * isn't null.
     */
    if (fp == NULL) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE,
            "Null FILE * pointer provided to savefile open routine");
        return (NULL);
    }

    /*
     * Read the first 4 bytes of the file; the network analyzer dump
     * file formats we support (pcap and pcapng), and several other
     * formats we might support in the future (such as snoop, DOS and
     * Windows Sniffer, and Microsoft Network Monitor) all have magic
     * numbers that are unique in their first 4 bytes.
     */
    amt_read = fread(&magic, 1, sizeof(magic), fp);
    if (amt_read != sizeof(magic)) {
        if (ferror(fp)) {
            pcap_fmt_errmsg_for_errno(errbuf, PCAP_ERRBUF_SIZE,
                errno, "error reading dump file");
        } else {
            snprintf(errbuf, PCAP_ERRBUF_SIZE,
                "truncated dump file; tried to read %zu file header bytes, only got %zu",
                sizeof(magic), amt_read);
        }
        return (NULL);
    }

    /*
     * Try all file types.
     */
    for (i = 0; i < N_FILE_TYPES; i++) {
        p = (*check_headers[i])(magic, fp, precision, errbuf, &err);
        if (p != NULL) {
            /* Yup, that's it. */
            goto found;
        }
        if (err) {
            /*
             * Error trying to read the header.
             */
            return (NULL);
        }
    }

    /*
     * Well, who knows what this mess is....
     */
    snprintf(errbuf, PCAP_ERRBUF_SIZE, "unknown file format");
    return (NULL);

found:
    p->rfile = fp;

    p->activated = 1;

    return (p);
}

pcap_t *pcap_open_offline_with_tstamp_precision(const char *fname, u_int precision, char *errbuf)
{
    FILE *fp;
    pcap_t *p;

    if (fname == NULL) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE,
            "A null pointer was supplied as the file name");
        return (NULL);
    }
    fp = fopen(fname, "rb");
    if (fp == NULL) {
        pcap_fmt_errmsg_for_errno(errbuf, PCAP_ERRBUF_SIZE,
            errno, "%s", fname);
        return (NULL);
    }
    p = pcap_fopen_offline_with_tstamp_precision(fp, precision, errbuf);
    if (p == NULL) {
        fclose(fp);
    }
    return (p);
}

pcap_t *pcap_open_offline(const char *fname, char *errbuf)
{
    return (pcap_open_offline_with_tstamp_precision(fname, PCAP_TSTAMP_PRECISION_MICRO, errbuf));
}

/*
 * Read packets from a capture file, and call the callback for each
 * packet.
 * If cnt > 0, return after 'cnt' packets, otherwise continue until eof.
 */
int pcap_offline_read(pcap_t *p, int cnt, pcap_handler callback, u_char *user)
{
    //struct bpf_insn *fcode;
    int n = 0;
    u_char *data;

    /*
     * This can conceivably process more than INT_MAX packets,
     * which would overflow the packet count, causing it either
     * to look like a negative number, and thus cause us to
     * return a value that looks like an error, or overflow
     * back into positive territory, and thus cause us to
     * return a too-low count.
     *
     * Therefore, if the packet count is unlimited, we clip
     * it at INT_MAX; this routine is not expected to
     * process packets indefinitely, so that's not an issue.
     */
    if (PACKET_COUNT_IS_UNLIMITED(cnt))
        cnt = INT_MAX;

    for (;;) {
        struct pcap_pkthdr h;
        int status;

        /*
         * Has "pcap_breakloop()" been called?
         * If so, return immediately - if we haven't read any
         * packets, clear the flag and return -2 to indicate
         * that we were told to break out of the loop, otherwise
         * leave the flag set, so that the *next* call will break
         * out of the loop without having read any packets, and
         * return the number of packets we've processed so far.
         */
        if (p->break_loop) {
            if (n == 0) {
                p->break_loop = 0;
                return (-2);
            } else
                return (n);
        }

        status = p->next_packet_op(p, &h, &data);
        if (status < 0) {
            /*
             * Error.  Pass it back to the caller.
             */
            return (status);
        }
        if (status == 0) {
            /*
             * EOF.  Nothing more to process;
             */
            break;
        }

        /*
         * OK, we've read a packet; run it through the filter
         * and, if it passes, process it.
         */
        //if ((fcode = p->fcode.bf_insns) == NULL ||
        //    pcap_filter(fcode, data, h.len, h.caplen)) {
        //    (*callback)(user, &h, data);
        //    n++;    /* count the packet */
        //    if (n >= cnt)
        //        break;
        //}
    }
    /*XXX this breaks semantics tcpslice expects */
    return (n);
}




