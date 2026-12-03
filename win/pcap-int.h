
#pragma once

#include "fmtutils.h"

typedef int sig_atomic_t;

struct pcap_opt {
    char    *device;
    int timeout;    /* timeout for buffering */
    u_int   buffer_size;
    int promisc;
    int rfmon;      /* monitor mode */
    int immediate;  /* immediate mode - deliver packets as soon as they arrive */
    int nonblock;   /* non-blocking mode - don't wait for packets to be delivered, return "no packets available" */
    int tstamp_type;
    int tstamp_precision;

    /*
     * Platform-dependent options.
     */
    int protocol;   /* protocol to use when creating PF_PACKET socket */
};

typedef int (*activate_op_t)(pcap_t *);
typedef int (*can_set_rfmon_op_t)(pcap_t *);
typedef int (*read_op_t)(pcap_t *, int cnt, pcap_handler, u_char *);
typedef int (*next_packet_op_t)(pcap_t *, struct pcap_pkthdr *, u_char **);
typedef int (*inject_op_t)(pcap_t *, const void *, int);
typedef void    (*save_current_filter_op_t)(pcap_t *, const char *);
typedef int (*setfilter_op_t)(pcap_t *, struct bpf_program *);
typedef int (*setdirection_op_t)(pcap_t *, pcap_direction_t);
typedef int (*set_datalink_op_t)(pcap_t *, int);
typedef int (*getnonblock_op_t)(pcap_t *);
typedef int (*setnonblock_op_t)(pcap_t *, int);
typedef int (*stats_op_t)(pcap_t *, struct pcap_stat *);
typedef void    (*breakloop_op_t)(pcap_t *);
typedef void    (*cleanup_op_t)(pcap_t *);

/*
 * We put all the stuff used in the read code path at the beginning,
 * to try to keep it together in the same cache line or lines.
 */
struct pcap {
    /*
     * Method to call to read packets on a live capture.
     */
    read_op_t read_op;

    /*
     * Method to call to read the next packet from a savefile.
     */
    next_packet_op_t next_packet_op;

    int fd;

    /*
     * Read buffer.
     */
    u_int bufsize;
    u_char *buffer;
    u_char *bp;
    int cc;

    sig_atomic_t break_loop; /* flag set to force break from packet-reading loop */

    void *priv;     /* private data for methods */

    int swapped;
    FILE *rfile;        /* null if live capture, non-null if savefile */

    /*
     * File version number; meaningful only for a savefile, but we
     * keep it here so that apps that (mistakenly) ask for the
     * version numbers will get the same zero values that they
     * always did.
     */
    int version_major;
    int version_minor;

    int snapshot;
    int linktype;       /* Network linktype */
    int linktype_ext;   /* Extended information stored in the linktype field of a file */
    int offset;     /* offset for proper alignment */
    int activated;      /* true if the capture is really started */
    int oldstyle;       /* if we're opening with pcap_open_live() */

    struct pcap_opt opt;

    /*
     * Place holder for pcap_next().
     */
    u_char *pkt;

    /* We're accepting only packets in this direction/these directions. */
    pcap_direction_t direction;


    char errbuf[PCAP_ERRBUF_SIZE + 1];

    struct pcap_pkthdr pcap_header; /* This is needed for the pcap_next_ex() to work */

    /*
     * More methods.
     */
    activate_op_t activate_op;
    can_set_rfmon_op_t can_set_rfmon_op;
    inject_op_t inject_op;
    //save_current_filter_op_t save_current_filter_op;
    //setfilter_op_t setfilter_op;
    setdirection_op_t setdirection_op;
    set_datalink_op_t set_datalink_op;
    getnonblock_op_t getnonblock_op;
    setnonblock_op_t setnonblock_op;
    stats_op_t stats_op;
    breakloop_op_t breakloop_op;

    /*
     * Routine to use as callback for pcap_next()/pcap_next_ex().
     */
    pcap_handler oneshot_callback;

    cleanup_op_t cleanup_op;
};

/*
 * This is a timeval as stored in a savefile.
 * It has to use the same types everywhere, independent of the actual
 * `struct timeval'; `struct timeval' has 32-bit tv_sec values on some
 * platforms and 64-bit tv_sec values on other platforms, and writing
 * out native `struct timeval' values would mean files could only be
 * read on systems with the same tv_sec size as the system on which
 * the file was written.
 */

struct pcap_timeval {
    bpf_int32 tv_sec;       /* seconds */
    bpf_int32 tv_usec;      /* microseconds */
};

/*
 * This is a `pcap_pkthdr' as actually stored in a savefile.
 *
 * Do not change the format of this structure, in any way (this includes
 * changes that only affect the length of fields in this structure),
 * and do not make the time stamp anything other than seconds and
 * microseconds (e.g., seconds and nanoseconds).  Instead:
 *
 *  introduce a new structure for the new format;
 *
 *  send mail to "tcpdump-workers@lists.tcpdump.org", requesting
 *  a new magic number for your new capture file format, and, when
 *  you get the new magic number, put it in "savefile.c";
 *
 *  use that magic number for save files with the changed record
 *  header;
 *
 *  make the code in "savefile.c" capable of reading files with
 *  the old record header as well as files with the new record header
 *  (using the magic number to determine the header format).
 *
 * Then supply the changes by forking the branch at
 *
 *  https://github.com/the-tcpdump-group/libpcap/tree/master
 *
 * and issuing a pull request, so that future versions of libpcap and
 * programs that use it (such as tcpdump) will be able to read your new
 * capture file format.
 */

struct pcap_sf_pkthdr {
    struct pcap_timeval ts; /* time stamp */
    bpf_u_int32 caplen;     /* length of portion present */
    bpf_u_int32 len;        /* length of this packet (off wire) */
};

/*
 * User data structure for the one-shot callback used for pcap_next()
 * and pcap_next_ex().
 */
struct oneshot_userdata {
    struct pcap_pkthdr *hdr;
    const u_char **pkt;
    pcap_t *pd;
};

#ifndef min
#define min(a, b) ((a) > (b) ? (b) : (a))
#endif

int pcap_offline_read(pcap_t *, int, pcap_handler, u_char *);

/*
 * Does the packet count argument to a module's read routine say
 * "supply packets until you run out of packets"?
 */
#define PACKET_COUNT_IS_UNLIMITED(count)    ((count) <= 0)

/*
 * This wrapper takes an error buffer pointer and a type to use for the
 * private data, and calls pcap_create_common(), passing it the error
 * buffer pointer, the size for the private data type, in bytes, and the
 * offset of the private data from the beginning of the structure, in
 * bytes.
 */
#define PCAP_OPEN_OFFLINE_COMMON(ebuf, type) \
    pcap_open_offline_common(ebuf, \
        sizeof (struct { pcap_t __common; type __private; }), \
        offsetof (struct { pcap_t __common; type __private; }, __private))
pcap_t  *pcap_open_offline_common(char *ebuf, size_t total_size, size_t private_data);
bpf_u_int32 pcap_adjust_snapshot(bpf_u_int32 linktype, bpf_u_int32 snaplen);
void    pcap_sf_cleanup(pcap_t *p);
/*
 * On other OSes, just use Boring Old fopen().
 */
#define pcap_charset_fopen(path, mode)  fopen((path), (mode))

