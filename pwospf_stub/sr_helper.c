/**********************************************************************
 * File: sr_helper.c
 * Date: Sat Oct 7 2023
 * Authors: Rupal Jain, Sarah Hyunju Song
 * Contact: jainrupal@arizona.edu, hyunjusong@arizona.edu 
 *
 * Description:
 *
 * This file contains all the functions that interact directly
 * with the routing table, as well as the main entry method
 * for routing.
 *
 * 
 **********************************************************************/


#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>

#include "sr_router.h"
#include "sr_protocol.h"
#include "sr_rt.h"

/**
 * Function to calculate ICMP checksum
 * 
 * @param icmp_hdr Pointer to the ICMP header
 * @param len      Length of the ICMP packet
 * @return         16-bit ICMP checksum value
*/
uint16_t icmp_cksum(const void *_data, int len)
{
    const uint16_t *data = (const uint16_t *)_data;
    uint32_t sum = 0;

    while (len > 1)
    {
        sum += *data++;
        len -= 2;

        if (sum & 0xFFFF0000)
        {
            /* Carry occurred, so wrap around */
            sum = (sum & 0xFFFF) + 1;
        }
    }

    /* If there's one byte left, adding it (assuming zero padding) */
    if (len > 0)
    {
        sum += *((const uint8_t *)data) << 8;
    }

    while (sum > 0xFFFF)
    {
        sum = (sum >> 16) + (sum & 0xFFFF);
    }

    return (uint16_t)(~sum);
}

u_short chksum(u_short *buf, int count)
{
    register u_long sum = 0;
    while (count--)
    {
        sum += *buf++;
        if (sum & 0xFFFF0000)
        {
            /* carry occurred, so wrap around */
            sum &= 0xFFFF;
            sum++;
        }
    }
    return ~(sum & 0xFFFF);
}

/**
 * Returns True if the iIP in the current packet matches the IP of one of the routers. Else return False
 * 
 * @param sr      Pointer to the router instance
 * @param ip_hdr  Pointer to the IP header in the packet
 * @return        True if IP matches, False otherwise
 * 
 */
bool pktip_matcher(struct sr_instance *sr, struct ip *ip_hdr)
{
    struct sr_if *curr_packet = NULL;
    struct in_addr dest_ip_addr;
    inet_aton(inet_ntoa(ip_hdr->ip_dst), &dest_ip_addr);
    
    for (curr_packet = sr->if_list; curr_packet != NULL; curr_packet = curr_packet->next)
    {
        struct in_addr curr_ip_addr;
        curr_ip_addr.s_addr = curr_packet->ip;

        if (curr_ip_addr.s_addr == dest_ip_addr.s_addr)
        {
            return true;
        }
    }
    return false;
}

/**
 * Find the best matching routing table entry for the given IP address.
 *
 * @param sr  Pointer to the router instance
 * @param ip  IP address to find in the routing table
 * @return    Pointer to the best matching routing table entry
 */
struct sr_rt *find_rt(struct sr_instance *sr, uint32_t ip)
{
    struct sr_rt *curr_entry = 0;
    struct sr_rt *result = 0;
    int longprefix = 0;
    int countLeadingOnes(uint32_t mask)
    {
        int count = 0;
        while ((mask & 0x80000000) != 0)
        {
            count++;
            mask <<= 1;
        }
        return count;
    }
    struct sr_rt* base = NULL;
    for (curr_entry = sr->routing_table; curr_entry != NULL; curr_entry = curr_entry->next)
    {
        if (curr_entry->dest.s_addr == 0) {
          result = curr_entry;
        }
        int len = countLeadingOnes(ntohl(curr_entry->mask.s_addr));
        
         if (len > longprefix && ((ntohl(ip) & ntohl(curr_entry->mask.s_addr)) == (ntohl(curr_entry->dest.s_addr) & ntohl(curr_entry->mask.s_addr))))
        {
            result = curr_entry;
            longprefix = len;
            
        }
    }
    return result;
}



