#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <string.h>
#include <unistd.h>

#include "sr_router.h"
#include "sr_protocol.h"
#include "sr_rt.h"

uint16_t cksum (const void *_data, int len) {
  const uint8_t *data = _data;
  uint32_t sum;

  for (sum = 0;len >= 2; data += 2, len -= 2)
    sum += data[0] << 8 | data[1];
  if (len > 0)
    sum += data[0] << 8;
  while (sum > 0xffff)
    sum = (sum >> 16) + (sum & 0xffff);
  sum = htons (~sum);
  return sum ? sum : 0xffff;
}

uint16_t icmp_cksum(struct sr_icmp_hdr *icmp_hdr, int len)
{
    const uint16_t *data = (const uint16_t *)icmp_hdr;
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

    /* If there's one byte left, add it (assuming zero padding) */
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
    printf("I am in chksum %d\n", count);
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
 */
bool pktip_matcher(struct sr_instance *sr, struct ip *ip_hdr)
{
    struct sr_if *curr_packet = NULL;
    struct in_addr dest_ip_addr;
    inet_aton(inet_ntoa(ip_hdr->ip_dst), &dest_ip_addr);
    //printf("\n IP to match: %s\n", inet_ntoa(ip_hdr->ip_dst));

    for (curr_packet = sr->if_list; curr_packet != NULL; curr_packet = curr_packet->next)
    {
        struct in_addr curr_ip_addr;
        curr_ip_addr.s_addr = curr_packet->ip;

        if (curr_ip_addr.s_addr == dest_ip_addr.s_addr)
        {
            //printf("Router IP address is target!\n");
            return true;
        }
    }
    return false;
}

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
        //printf("\nLen: %d \n", len);
        printf("\nRouting table entry: %u\n", ntohl(curr_entry->dest.s_addr) & ntohl(curr_entry->mask.s_addr));
         if (len > longprefix && ((ntohl(ip) & ntohl(curr_entry->mask.s_addr)) == (ntohl(curr_entry->dest.s_addr) & ntohl(curr_entry->mask.s_addr))))
        {
            result = curr_entry;
            longprefix = len;
            
        }
    }
    // sr_print_routing_entry(result);
    printf("Longest %d\n", longprefix);
    return result;
}

uint16_t ethertype(uint8_t *buf) {
  struct sr_ethernet_hdr *ehdr = (struct sr_ethernet_hdr *)buf;
  return ntohs(ehdr->ether_type);
}

uint8_t ip_protocol(uint8_t *buf) {
  struct ip *iphdr = (struct ip *)(buf);
  return iphdr->ip_p;
}

/* Prints out formatted Ethernet address, e.g. 00:11:22:33:44:55 */
void print_addr_eth(uint8_t *addr) {
  int pos = 0;
  uint8_t cur;
  for (; pos < ETHER_ADDR_LEN; pos++) {
    cur = addr[pos];
    if (pos > 0)
      fprintf(stderr, ":");
    fprintf(stderr, "%02X", cur);
  }
  fprintf(stderr, "\n");
}


/* Prints out IP address as a string from in_addr */
void print_addr_ip(struct in_addr address) {
  char buf[INET_ADDRSTRLEN];
  if (inet_ntop(AF_INET, &address, buf, 100) == NULL)
    fprintf(stderr,"inet_ntop error on address conversion\n");
  else
    fprintf(stderr, "%s\n", buf);
}

/* Prints out IP address from integer value */
void print_addr_ip_int(uint32_t ip) {
  uint32_t curOctet = ip >> 24;
  fprintf(stderr, "%d.", curOctet);
  curOctet = (ip << 8) >> 24;
  fprintf(stderr, "%d.", curOctet);
  curOctet = (ip << 16) >> 24;
  fprintf(stderr, "%d.", curOctet);
  curOctet = (ip << 24) >> 24;
  fprintf(stderr, "%d\n", curOctet);
}


/* Prints out fields in Ethernet header. */
void print_hdr_eth(uint8_t *buf) {
  struct sr_ethernet_hdr *ehdr = (struct sr_ethernet_hdr *)buf;
  fprintf(stderr, "ETHERNET header:\n");
  fprintf(stderr, "\tdestination: ");
  print_addr_eth(ehdr->ether_dhost);
  fprintf(stderr, "\tsource: ");
  print_addr_eth(ehdr->ether_shost);
  fprintf(stderr, "\ttype: %d\n", ntohs(ehdr->ether_type));
}

/* Prints out fields in IP header. */
void print_hdr_ip(uint8_t *buf) {
  struct ip *iphdr = (struct ip *)(buf);
  fprintf(stderr, "IP header:\n");
  fprintf(stderr, "\tversion: %d\n", iphdr->ip_v);
  fprintf(stderr, "\theader length: %d\n", iphdr->ip_hl);
  fprintf(stderr, "\ttype of service: %d\n", iphdr->ip_tos);
  fprintf(stderr, "\tlength: %d\n", ntohs(iphdr->ip_len));
  fprintf(stderr, "\tid: %d\n", ntohs(iphdr->ip_id));

  if (ntohs(iphdr->ip_off) & IP_DF)
    fprintf(stderr, "\tfragment flag: DF\n");
  else if (ntohs(iphdr->ip_off) & IP_MF)
    fprintf(stderr, "\tfragment flag: MF\n");
  else if (ntohs(iphdr->ip_off) & IP_RF)
    fprintf(stderr, "\tfragment flag: R\n");

  fprintf(stderr, "\tfragment offset: %d\n", ntohs(iphdr->ip_off) & IP_OFFMASK);
  fprintf(stderr, "\tTTL: %d\n", iphdr->ip_ttl);
  fprintf(stderr, "\tprotocol: %d\n", iphdr->ip_p);

  /*Keep checksum in NBO*/
  fprintf(stderr, "\tchecksum: %d\n", iphdr->ip_sum);

  fprintf(stderr, "\tsource: ");
  print_addr_ip_int(ntohl(iphdr->ip_src.s_addr));

  fprintf(stderr, "\tdestination: ");
  print_addr_ip_int(ntohl(iphdr->ip_dst.s_addr));
}

/* Prints out ICMP header fields */
void print_hdr_icmp(uint8_t *buf) {
  struct sr_icmp_hdr *icmp_hdr = (struct sr_icmp_hdr *)(buf);
  fprintf(stderr, "ICMP header:\n");
  fprintf(stderr, "\ttype: %d\n", icmp_hdr->icmp_type);
  fprintf(stderr, "\tcode: %d\n", icmp_hdr->icmp_code);
  /* Keep checksum in NBO */
  fprintf(stderr, "\tchecksum: %d\n", icmp_hdr->icmp_sum);
}


/* Prints out fields in ARP header */
void print_hdr_arp(uint8_t *buf) {
  struct sr_arphdr *arp_hdr = (struct sr_arphdr *)(buf);
  fprintf(stderr, "ARP header\n");
  fprintf(stderr, "\thardware type: %d\n", ntohs(arp_hdr->ar_hrd));
  fprintf(stderr, "\tprotocol type: %d\n", ntohs(arp_hdr->ar_pro));
  fprintf(stderr, "\thardware address length: %d\n", arp_hdr->ar_hln);
  fprintf(stderr, "\tprotocol address length: %d\n", arp_hdr->ar_pln);
  fprintf(stderr, "\topcode: %d\n", ntohs(arp_hdr->ar_op));

  fprintf(stderr, "\tsender hardware address: ");
  print_addr_eth(arp_hdr->ar_sha);
  fprintf(stderr, "\tsender ip address: ");
  print_addr_ip_int(ntohl(arp_hdr->ar_sip));

  fprintf(stderr, "\ttarget hardware address: ");
  print_addr_eth(arp_hdr->ar_tha);
  fprintf(stderr, "\ttarget ip address: ");
  print_addr_ip_int(ntohl(arp_hdr->ar_tip));
}


/* Prints out all possible headers, starting from Ethernet */
void print_hdrs(uint8_t *buf, uint32_t length) {

  /* Ethernet */
  int minlength = sizeof(struct sr_ethernet_hdr);
  if (length < minlength) {
    fprintf(stderr, "Failed to print ETHERNET header, insufficient length\n");
    return;
  }

  uint16_t ethtype = ethertype(buf);
  print_hdr_eth(buf);

  if (ethtype == 0x0800) { /* IP */
    minlength += sizeof(struct ip);
    if (length < minlength) {
      fprintf(stderr, "Failed to print IP header, insufficient length\n");
      return;
    }

    print_hdr_ip(buf + sizeof(struct sr_ethernet_hdr));
    uint8_t ip_proto = ip_protocol(buf + sizeof(struct sr_ethernet_hdr));

    if (ip_proto == 0x0001) { /* ICMP */
      minlength += sizeof(struct sr_icmp_hdr);
      if (length < minlength)
        fprintf(stderr, "Failed to print ICMP header, insufficient length\n");
      else
        print_hdr_icmp(buf + sizeof(struct sr_ethernet_hdr) + sizeof(struct ip));
    }
  }
  else if (ethtype == 0x0806) { /* ARP */
    minlength += sizeof(struct sr_arphdr);
    if (length < minlength)
      fprintf(stderr, "Failed to print ARP header, insufficient length\n");
    else
      print_hdr_arp(buf + sizeof(struct sr_ethernet_hdr));
  }
  else {
    fprintf(stderr, "Unrecognized Ethernet Type: %d\n", ethtype);
  }
}
