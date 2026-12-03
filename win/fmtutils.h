
#pragma once

#include <stdarg.h>
#include <stdio.h>

__BEGIN_DECLS

extern void pcap_fmt_errmsg_for_errno(char *errbuf, size_t errbuflen, int errnum, const char *fmt, ...);
void pcap_vfmt_errmsg_for_errno(char *errbuf, size_t errbuflen, int errnum, const char *fmt, va_list ap);

__END_DECLS
