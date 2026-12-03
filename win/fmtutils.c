
#include <stdio.h>

#include "fmtutils.h"

/*
 * Generate an error message based on a format, arguments, and an
 * errno, with a message for the errno after the formatted output.
 */
void pcap_fmt_errmsg_for_errno(char *errbuf, size_t errbuflen, int errnum, const char *fmt, ...)
{
    va_list ap;

    va_start(ap, fmt);
    pcap_vfmt_errmsg_for_errno(errbuf, errbuflen, errnum, fmt, ap);
    va_end(ap);
}

void pcap_vfmt_errmsg_for_errno(char *errbuf, size_t errbuflen, int errnum, const char *fmt, va_list ap)
{
    size_t msglen;
    char *p;
    size_t errbuflen_remaining;

    (void)vsnprintf(errbuf, errbuflen, fmt, ap);
    msglen = strlen(errbuf);

    /*
     * Do we have enough space to append ": "?
     * Including the terminating '\0', that's 3 bytes.
     */
    if (msglen + 3 > errbuflen) {
        /* No - just give them what we've produced. */
        return;
    }
    p = errbuf + msglen;
    errbuflen_remaining = errbuflen - msglen;
    *p++ = ':';
    *p++ = ' ';
    *p = '\0';
    errbuflen_remaining -= 2;

    /*
     * Now append the string for the error code.
     */
    snprintf(p, errbuflen_remaining, "%s", pcap_strerror(errnum));
}


