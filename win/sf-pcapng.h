
#pragma once

#include <stdio.h>

__BEGIN_DECLS

extern pcap_t *pcap_ng_check_header(const uint8_t *magic, FILE *fp, u_int precision, char *errbuf, int *err);

__END_DECLS
