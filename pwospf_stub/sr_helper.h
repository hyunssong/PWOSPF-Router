/*-----------------------------------------------------------------------------
 * File: sr_helper.h
 * Date: Sat Oct 7 2023
 * Authors: Rupal Jain, Sarah Hyunju Song
 * Contact: jainrupal@arizona.edu, hyunjusong@arizona.edu 
 *  
 * Description: This file contains all the functions that interact directly
 * with the routing table, as well as the main entry method
 * for routing.
 * 
 *---------------------------------------------------------------------------*/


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
uint16_t icmp_cksum(const void *_data, int len);
u_short chksum(u_short *buf, int count);

bool pktip_matcher(struct sr_instance *sr, struct ip *ip_hdr);

struct sr_rt *find_rt(struct sr_instance *sr, uint32_t ip);

#endif