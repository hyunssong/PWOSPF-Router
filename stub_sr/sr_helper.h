#ifndef SR_HELPER_H
#define SR_HELPER_H

#include <stdbool.h>

#ifndef ICMP_REQUEST_TYPE
#define ICMP_REQUEST_TYPE 8
#endif
#ifndef ICMP_REPLY_TYPE
#define ICMP_REPLY_TYPE 0
#endif

/* Function to calculate checksum */
uint16_t icmp_cksum(struct sr_icmp_hdr *icmp_hdr, int len);
u_short chksum(u_short *buf, int count);

bool pktip_matcher(struct sr_instance *sr, struct ip *ip_hdr);

struct sr_rt *find_rt(struct sr_instance *sr, uint32_t ip);

#endif