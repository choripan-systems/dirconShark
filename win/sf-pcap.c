
#include "pcap-int.h"
#include "pcap-util.h"
#include "sf-pcap.h"

/*
 * Standard libpcap format.
 *
 * The same value is used in the rpcap protocol as an indication of
 * the server byte order, to let the client know whether it needs to
 * byte-swap some host-byte-order metadata.
 */
#define TCPDUMP_MAGIC       0xa1b2c3d4

/*
 * Alexey Kuznetzov's modified libpcap format.
 */
#define KUZNETZOV_TCPDUMP_MAGIC 0xa1b2cd34

/*
 * Reserved for Francisco Mesquita <francisco.mesquita@radiomovel.pt>
 * for another modified format.
 */
#define FMESQUITA_TCPDUMP_MAGIC 0xa1b234cd

/*
 * Navtel Communications' format, with nanosecond timestamps,
 * as per a request from Dumas Hwang <dumas.hwang@navtelcom.com>.
 */
#define NAVTEL_TCPDUMP_MAGIC    0xa12b3c4d

/*
 * Normal libpcap format, except for seconds/nanoseconds timestamps,
 * as per a request by Ulf Lamping <ulf.lamping@web.de>
 */
#define NSEC_TCPDUMP_MAGIC  0xa1b23c4d

/*
 * Used for identification of cbpf-savefile(5).
 */
#define CBPF_SAVEFILE_MAGIC 0xa1b2c3cb

static int pcap_next_packet(pcap_t *p, struct pcap_pkthdr *hdr, u_char **datap);

/*
 * Private data for reading pcap savefiles.
 */
typedef enum {
    NOT_SWAPPED,
    SWAPPED,
    MAYBE_SWAPPED
} swapped_type_t;

typedef enum {
    PASS_THROUGH,
    SCALE_UP,
    SCALE_DOWN
} tstamp_scale_type_t;

struct pcap_sf {
    size_t hdrsize;
    swapped_type_t lengths_swapped;
    tstamp_scale_type_t scale_type;
};

/*
 * Check whether this is a pcap savefile and, if it is, extract the
 * relevant information from the header.
 */
pcap_t *pcap_check_header(const uint8_t *magic, FILE *fp, u_int precision, char *errbuf, int *err)
{
    bpf_u_int32 magic_int;
    struct pcap_file_header hdr;
    size_t amt_read;
    pcap_t *p;
    int swapped = 0;
    struct pcap_sf *ps;

    /*
     * Assume no read errors.
     */
    *err = 0;

    /*
     * Check whether the first 4 bytes of the file are the magic
     * number for a pcap savefile, or for a byte-swapped pcap
     * savefile.
     */
    memcpy(&magic_int, magic, sizeof(magic_int));
    if (magic_int != TCPDUMP_MAGIC &&
        magic_int != KUZNETZOV_TCPDUMP_MAGIC &&
        magic_int != NSEC_TCPDUMP_MAGIC) {
        magic_int = SWAPLONG(magic_int);
        if (magic_int != TCPDUMP_MAGIC &&
            magic_int != KUZNETZOV_TCPDUMP_MAGIC &&
            magic_int != NSEC_TCPDUMP_MAGIC)
            return (NULL);  /* nope */
        swapped = 1;
    }

    /*
     * They are.  Put the magic number in the header, and read
     * the rest of the header.
     */
    hdr.magic = magic_int;
    amt_read = fread(((char *)&hdr) + sizeof hdr.magic, 1,
        sizeof(hdr) - sizeof(hdr.magic), fp);
    if (amt_read != sizeof(hdr) - sizeof(hdr.magic)) {
        if (ferror(fp)) {
            pcap_fmt_errmsg_for_errno(errbuf, PCAP_ERRBUF_SIZE,
                errno, "error reading dump file");
        } else {
            snprintf(errbuf, PCAP_ERRBUF_SIZE,
                "truncated dump file; tried to read %zu file header bytes, only got %zu",
                sizeof(hdr), amt_read);
        }
        *err = 1;
        return (NULL);
    }

    /*
     * If it's a byte-swapped capture file, byte-swap the header.
     */
    if (swapped) {
        hdr.version_major = SWAPSHORT(hdr.version_major);
        hdr.version_minor = SWAPSHORT(hdr.version_minor);
        hdr.thiszone = SWAPLONG(hdr.thiszone);
        hdr.sigfigs = SWAPLONG(hdr.sigfigs);
        hdr.snaplen = SWAPLONG(hdr.snaplen);
        hdr.linktype = SWAPLONG(hdr.linktype);
    }

    if (hdr.version_major < PCAP_VERSION_MAJOR) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE,
            "archaic pcap savefile format");
        *err = 1;
        return (NULL);
    }

    /*
     * currently only versions 2.[0-4] are supported with
     * the exception of 543.0 for DG/UX tcpdump.
     */
    if (! ((hdr.version_major == PCAP_VERSION_MAJOR &&
        hdr.version_minor <= PCAP_VERSION_MINOR) ||
           (hdr.version_major == 543 &&
        hdr.version_minor == 0))) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE,
             "unsupported pcap savefile version %u.%u",
             hdr.version_major, hdr.version_minor);
        *err = 1;
        return NULL;
    }

    /*
     * Check the main reserved field.
     */
    if (LT_RESERVED1(hdr.linktype) != 0) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE,
             "savefile linktype reserved field not zero (0x%08x)",
             LT_RESERVED1(hdr.linktype));
        *err = 1;
        return NULL;
    }

    /*
     * OK, this is a good pcap file.
     * Allocate a pcap_t for it.
     */
    p = PCAP_OPEN_OFFLINE_COMMON(errbuf, struct pcap_sf);
    if (p == NULL) {
        /* Allocation failed. */
        *err = 1;
        return (NULL);
    }
    p->swapped = swapped;
    p->version_major = hdr.version_major;
    p->version_minor = hdr.version_minor;
    //p->linktype = linktype_to_dlt(LT_LINKTYPE(hdr.linktype));
    p->linktype = DLT_EN10MB;
    p->linktype_ext = LT_LINKTYPE_EXT(hdr.linktype);
    p->snapshot = pcap_adjust_snapshot(p->linktype, hdr.snaplen);

    p->next_packet_op = pcap_next_packet;

    ps = p->priv;

    p->opt.tstamp_precision = precision;

    /*
     * Will we need to scale the timestamps to match what the
     * user wants?
     */
    switch (precision) {

    case PCAP_TSTAMP_PRECISION_MICRO:
        if (magic_int == NSEC_TCPDUMP_MAGIC) {
            /*
             * The file has nanoseconds, the user
             * wants microseconds; scale the
             * precision down.
             */
            ps->scale_type = SCALE_DOWN;
        } else {
            /*
             * The file has microseconds, the
             * user wants microseconds; nothing to do.
             */
            ps->scale_type = PASS_THROUGH;
        }
        break;

    case PCAP_TSTAMP_PRECISION_NANO:
        if (magic_int == NSEC_TCPDUMP_MAGIC) {
            /*
             * The file has nanoseconds, the
             * user wants nanoseconds; nothing to do.
             */
            ps->scale_type = PASS_THROUGH;
        } else {
            /*
             * The file has microseconds, the user
             * wants nanoseconds; scale the
             * precision up.
             */
            ps->scale_type = SCALE_UP;
        }
        break;

    default:
        snprintf(errbuf, PCAP_ERRBUF_SIZE,
            "unknown time stamp resolution %u", precision);
        free(p);
        *err = 1;
        return (NULL);
    }

    /*
     * We interchanged the caplen and len fields at version 2.3,
     * in order to match the bpf header layout.  But unfortunately
     * some files were written with version 2.3 in their headers
     * but without the interchanged fields.
     *
     * In addition, DG/UX tcpdump writes out files with a version
     * number of 543.0, and with the caplen and len fields in the
     * pre-2.3 order.
     */
    switch (hdr.version_major) {

    case 2:
        if (hdr.version_minor < 3)
            ps->lengths_swapped = SWAPPED;
        else if (hdr.version_minor == 3)
            ps->lengths_swapped = MAYBE_SWAPPED;
        else
            ps->lengths_swapped = NOT_SWAPPED;
        break;

    case 543:
        ps->lengths_swapped = SWAPPED;
        break;

    default:
        ps->lengths_swapped = NOT_SWAPPED;
        break;
    }

#if 0
    if (magic_int == KUZNETZOV_TCPDUMP_MAGIC) {
        /*
         * XXX - the patch that's in some versions of libpcap
         * changes the packet header but not the magic number,
         * and some other versions with this magic number have
         * some extra debugging information in the packet header;
         * we'd have to use some hacks^H^H^H^H^Hheuristics to
         * detect those variants.
         *
         * Ethereal does that, but it does so by trying to read
         * the first two packets of the file with each of the
         * record header formats.  That currently means it seeks
         * backwards and retries the reads, which doesn't work
         * on pipes.  We want to be able to read from a pipe, so
         * that strategy won't work; we'd have to buffer some
         * data ourselves and read from that buffer in order to
         * make that work.
         */
        ps->hdrsize = sizeof(struct pcap_sf_patched_pkthdr);

        if (p->linktype == DLT_EN10MB) {
            /*
             * This capture might have been done in raw mode
             * or cooked mode.
             *
             * If it was done in cooked mode, p->snapshot was
             * passed to recvfrom() as the buffer size, meaning
             * that the most packet data that would be copied
             * would be p->snapshot.  However, a faked Ethernet
             * header would then have been added to it, so the
             * most data that would be in a packet in the file
             * would be p->snapshot + 14.
             *
             * We can't easily tell whether the capture was done
             * in raw mode or cooked mode, so we'll assume it was
             * cooked mode, and add 14 to the snapshot length.
             * That means that, for a raw capture, the snapshot
             * length will be misleading if you use it to figure
             * out why a capture doesn't have all the packet data,
             * but there's not much we can do to avoid that.
             *
             * But don't grow the snapshot length past the
             * maximum value of an int.
             */
            if (p->snapshot <= INT_MAX - 14)
                p->snapshot += 14;
            else
                p->snapshot = INT_MAX;
        }
    } else
#endif
        ps->hdrsize = sizeof(struct pcap_sf_pkthdr);

    /*
     * Allocate a buffer for the packet data.
     * Choose the minimum of the file's snapshot length and 2K bytes;
     * that should be enough for most network packets - we'll grow it
     * if necessary.  That way, we don't allocate a huge chunk of
     * memory just because there's a huge snapshot length, as the
     * snapshot length might be larger than the size of the largest
     * packet.
     */
    p->bufsize = p->snapshot;
    if (p->bufsize > 2048)
        p->bufsize = 2048;
    p->buffer = malloc(p->bufsize);
    if (p->buffer == NULL) {
        snprintf(errbuf, PCAP_ERRBUF_SIZE, "out of memory");
        free(p);
        *err = 1;
        return (NULL);
    }

    p->cleanup_op = pcap_sf_cleanup;

    return (p);
}

static int pcap_next_packet(pcap_t *p, struct pcap_pkthdr *hdr, u_char **data)
{
    struct pcap_sf *ps = p->priv;
    struct pcap_sf_patched_pkthdr sf_hdr;
    FILE *fp = p->rfile;
    size_t amt_read;
    bpf_u_int32 t;

    /*
     * Read the packet header; the structure we use as a buffer
     * is the longer structure for files generated by the patched
     * libpcap, but if the file has the magic number for an
     * unpatched libpcap we only read as many bytes as the regular
     * header has.
     */
    amt_read = fread(&sf_hdr, 1, ps->hdrsize, fp);
    if (amt_read != ps->hdrsize) {
        if (ferror(fp)) {
            pcap_fmt_errmsg_for_errno(p->errbuf, PCAP_ERRBUF_SIZE,
                errno, "error reading dump file");
            return (-1);
        } else {
            if (amt_read != 0) {
                snprintf(p->errbuf, PCAP_ERRBUF_SIZE,
                    "truncated dump file; tried to read %zu header bytes, only got %zu",
                    ps->hdrsize, amt_read);
                return (-1);
            }
            /* EOF */
            return (0);
        }
    }

    if (p->swapped) {
        /* these were written in opposite byte order */
        hdr->caplen = SWAPLONG(sf_hdr.caplen);
        hdr->len = SWAPLONG(sf_hdr.len);
        hdr->ts.tv_sec = SWAPLONG(sf_hdr.ts.tv_sec);
        hdr->ts.tv_usec = SWAPLONG(sf_hdr.ts.tv_usec);
    } else {
        hdr->caplen = sf_hdr.caplen;
        hdr->len = sf_hdr.len;
        hdr->ts.tv_sec = sf_hdr.ts.tv_sec;
        hdr->ts.tv_usec = sf_hdr.ts.tv_usec;
    }

    switch (ps->scale_type) {

    case PASS_THROUGH:
        /*
         * Just pass the time stamp through.
         */
        break;

    case SCALE_UP:
        /*
         * File has microseconds, user wants nanoseconds; convert
         * it.
         */
        hdr->ts.tv_usec = hdr->ts.tv_usec * 1000;
        break;

    case SCALE_DOWN:
        /*
         * File has nanoseconds, user wants microseconds; convert
         * it.
         */
        hdr->ts.tv_usec = hdr->ts.tv_usec / 1000;
        break;
    }

    /* Swap the caplen and len fields, if necessary. */
    switch (ps->lengths_swapped) {

    case NOT_SWAPPED:
        break;

    case MAYBE_SWAPPED:
        if (hdr->caplen <= hdr->len) {
            /*
             * The captured length is <= the actual length,
             * so presumably they weren't swapped.
             */
            break;
        }
        /* FALLTHROUGH */

    case SWAPPED:
        t = hdr->caplen;
        hdr->caplen = hdr->len;
        hdr->len = t;
        break;
    }

    /*
     * Is the packet bigger than we consider sane?
     */
    if (hdr->caplen > max_snaplen_for_dlt(p->linktype)) {
        /*
         * Yes.  This may be a damaged or fuzzed file.
         *
         * Is it bigger than the snapshot length?
         * (We don't treat that as an error if it's not
         * bigger than the maximum we consider sane; see
         * below.)
         */
        if (hdr->caplen > (bpf_u_int32)p->snapshot) {
            snprintf(p->errbuf, PCAP_ERRBUF_SIZE,
                "invalid packet capture length %u, bigger than "
                "snaplen of %d", hdr->caplen, p->snapshot);
        } else {
            snprintf(p->errbuf, PCAP_ERRBUF_SIZE,
                "invalid packet capture length %u, bigger than "
                "maximum of %u", hdr->caplen,
                max_snaplen_for_dlt(p->linktype));
        }
        return (-1);
    }

    if (hdr->caplen > (bpf_u_int32)p->snapshot) {
        /*
         * The packet is bigger than the snapshot length
         * for this file.
         *
         * This can happen due to Solaris 2.3 systems tripping
         * over the BUFMOD problem and not setting the snapshot
         * length correctly in the savefile header.
         *
         * libpcap 0.4 and later on Solaris 2.3 should set the
         * snapshot length correctly in the pcap file header,
         * even though they don't set a snapshot length in bufmod
         * (the buggy bufmod chops off the *beginning* of the
         * packet if a snapshot length is specified); they should
         * also reduce the captured length, as supplied to the
         * per-packet callback, to the snapshot length if it's
         * greater than the snapshot length, so the code using
         * libpcap should see the packet cut off at the snapshot
         * length, even though the full packet is copied up to
         * userland.
         *
         * However, perhaps some versions of libpcap failed to
         * set the snapshot length correctly in the file header
         * or the per-packet header, or perhaps this is a
         * corrupted savefile or a savefile built/modified by a
         * fuzz tester, so we check anyway.  We grow the buffer
         * to be big enough for the snapshot length, read up
         * to the snapshot length, discard the rest of the
         * packet, and report the snapshot length as the captured
         * length; we don't want to hand our caller a packet
         * bigger than the snapshot length, because they might
         * be assuming they'll never be handed such a packet,
         * and might copy the packet into a snapshot-length-
         * sized buffer, assuming it'll fit.
         */
        size_t bytes_to_discard;
        size_t bytes_to_read, bytes_read;
        char discard_buf[4096];

        if (hdr->caplen > p->bufsize) {
            /*
             * Grow the buffer to the snapshot length.
             */
            if (!grow_buffer(p, p->snapshot))
                return (-1);
        }

        /*
         * Read the first p->snapshot bytes into the buffer.
         */
        amt_read = fread(p->buffer, 1, p->snapshot, fp);
        if (amt_read != (bpf_u_int32)p->snapshot) {
            if (ferror(fp)) {
                pcap_fmt_errmsg_for_errno(p->errbuf,
                     PCAP_ERRBUF_SIZE, errno,
                    "error reading dump file");
            } else {
                /*
                 * Yes, this uses hdr->caplen; technically,
                 * it's true, because we would try to read
                 * and discard the rest of those bytes, and
                 * that would fail because we got EOF before
                 * the read finished.
                 */
                snprintf(p->errbuf, PCAP_ERRBUF_SIZE,
                    "truncated dump file; tried to read %d captured bytes, only got %zu",
                    p->snapshot, amt_read);
            }
            return (-1);
        }

        /*
         * Now read and discard what's left.
         */
        bytes_to_discard = hdr->caplen - p->snapshot;
        bytes_read = amt_read;
        while (bytes_to_discard != 0) {
            bytes_to_read = bytes_to_discard;
            if (bytes_to_read > sizeof (discard_buf))
                bytes_to_read = sizeof (discard_buf);
            amt_read = fread(discard_buf, 1, bytes_to_read, fp);
            bytes_read += amt_read;
            if (amt_read != bytes_to_read) {
                if (ferror(fp)) {
                    pcap_fmt_errmsg_for_errno(p->errbuf,
                        PCAP_ERRBUF_SIZE, errno,
                        "error reading dump file");
                } else {
                    snprintf(p->errbuf, PCAP_ERRBUF_SIZE,
                        "truncated dump file; tried to read %u captured bytes, only got %zu",
                        hdr->caplen, bytes_read);
                }
                return (-1);
            }
            bytes_to_discard -= amt_read;
        }

        /*
         * Adjust caplen accordingly, so we don't get confused later
         * as to how many bytes we have to play with.
         */
        hdr->caplen = p->snapshot;
    } else {
        /*
         * The packet is within the snapshot length for this file.
         */
        if (hdr->caplen > p->bufsize) {
            /*
             * Grow the buffer to the next power of 2, or
             * the snaplen, whichever is lower.
             */
            u_int new_bufsize;

            new_bufsize = hdr->caplen;
            /*
             * https://graphics.stanford.edu/~seander/bithacks.html#RoundUpPowerOf2
             */
            new_bufsize--;
            new_bufsize |= new_bufsize >> 1;
            new_bufsize |= new_bufsize >> 2;
            new_bufsize |= new_bufsize >> 4;
            new_bufsize |= new_bufsize >> 8;
            new_bufsize |= new_bufsize >> 16;
            new_bufsize++;

            if (new_bufsize > (u_int)p->snapshot)
                new_bufsize = p->snapshot;

            if (!grow_buffer(p, new_bufsize))
                return (-1);
        }

        /* read the packet itself */
        amt_read = fread(p->buffer, 1, hdr->caplen, fp);
        if (amt_read != hdr->caplen) {
            if (ferror(fp)) {
                pcap_fmt_errmsg_for_errno(p->errbuf,
                    PCAP_ERRBUF_SIZE, errno,
                    "error reading dump file");
            } else {
                snprintf(p->errbuf, PCAP_ERRBUF_SIZE,
                    "truncated dump file; tried to read %u captured bytes, only got %zu",
                    hdr->caplen, amt_read);
            }
            return (-1);
        }
    }
    *data = p->buffer;

    pcap_post_process(p->linktype, p->swapped, hdr, *data);

    return (1);
}


/*
 * Check whether this is a pcapng savefile and, if it is, extract the
 * relevant information from the header.
 */
pcap_t *pcap_ng_check_header(const uint8_t *magic, FILE *fp, u_int precision, char *errbuf, int *err)
{
    // TBD
    return (NULL);
}




