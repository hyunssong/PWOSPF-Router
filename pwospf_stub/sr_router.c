/**********************************************************************
 * file:  sr_router.c 
 * date:  Mon Feb 18 12:50:42 PST 2002  
 * Contact: casado@stanford.edu 
 *
 * Description:
 * 
 * This file contains all the functions that interact directly
 * with the routing table, as well as the main entry method
 * for routing.
 *
 * #1693354266
 * 
 **********************************************************************/

#include <stdio.h>
#include <assert.h>


#include "sr_if.h"
#include "sr_rt.h"
#include "sr_pwospf.h"
#include "sr_router.h"
#include "sr_protocol.h"
#include "sr_arpcache.h"
#include "sr_helper.h"

/*--------------------------------------------------------------------- 
 * Method: sr_init(void)
 * Scope:  Global
 *
 * Initialize the routing subsystem
 * 
 *---------------------------------------------------------------------*/
static uint16_t IP_ID = 0;
void sr_init(struct sr_instance* sr) 
{
    /* REQUIRES */
    assert(sr);
    /* Initialize cache and cache cleanup thread */
    sr_arpcache_init(&(sr->cache));

    pthread_attr_init(&(sr->attr));
    pthread_attr_setdetachstate(&(sr->attr), PTHREAD_CREATE_JOINABLE);
    pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
    pthread_attr_setscope(&(sr->attr), PTHREAD_SCOPE_SYSTEM);
    pthread_t thread;
    // cleanup
    pthread_create(&thread, &(sr->attr), sr_arpcache_cleanup, sr);

   /* moved to sr_vns_comm.c, after HWINFO has been received and processed */
   /* pwospf_init(sr); */
} /* -- sr_init -- */
/**
 * Method: send_arp_request(struct sr_instance *sr, uint32_t target_ip, char *interface)
 * Scope:  Global
 *
 * Send ARP Request to Find the Corresponding MAC Address
 *
 * This function is responsible for sending an ARP request packet on the specified
 * network interface to resolve the MAC address corresponding to a given target IP address.
 * It constructs an ARP request packet with the appropriate fields filled in, such as Ethernet
 * and ARP headers. The Ethernet header contains the source MAC address of the sending interface
 * and a broadcast destination MAC address. The ARP header specifies the ARP operation as a request,
 * the sender's IP and MAC addresses, and the target IP address with an unknown target MAC address.
 * The constructed ARP request packet is then broadcasted on the network to request the MAC address
 * associated with the target IP.
 */
void send_arp_request(struct sr_instance *sr, uint32_t target_ip, char *interface)
{
    uint8_t *req = (uint8_t *)malloc(sizeof(struct sr_ethernet_hdr) + sizeof(struct sr_arphdr));
    struct sr_ethernet_hdr *eth_hdr = (struct sr_ethernet_hdr *)req;
    struct sr_arphdr *arp_hdr = (struct sr_arphdr *)(req + sizeof(struct sr_ethernet_hdr));

    struct sr_if *iface = sr_get_interface(sr, interface);
    arp_hdr->ar_hrd = htons(0x0001);
    arp_hdr->ar_pro = htons(0x0800);
    arp_hdr->ar_hln = ETHER_ADDR_LEN;
    arp_hdr->ar_pln = IP_ADDR_LEN;
    arp_hdr->ar_op = htons(0x0001);

    arp_hdr->ar_sip = iface->ip;
    arp_hdr->ar_tip = htonl(target_ip);
    memcpy(arp_hdr->ar_sha, iface->addr, ETHER_ADDR_LEN);
    memset(arp_hdr->ar_tha, 0, ETHER_ADDR_LEN);
    eth_hdr->ether_type = htons(0x0806);
    memcpy(eth_hdr->ether_shost, arp_hdr->ar_sha, ETHER_ADDR_LEN);

    // broadcast destination
    uint8_t broadcast[ETHER_ADDR_LEN] = {0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF};
    memcpy(eth_hdr->ether_dhost, broadcast, ETHER_ADDR_LEN);

    // send ARP request packet
    sr_send_packet(sr, req, sizeof(struct sr_ethernet_hdr) + sizeof(struct sr_arphdr), interface);
}

/**
 * Method: handle_arp_request(struct sr_instance *sr, struct sr_arphdr *hdr, char *interface, int ips_same)
 * Scope:  Global
 *
 * Handle ARP Request Packet
 *
 * This function is responsible for processing ARP request packets. It first checks if
 * the IP address in the received ARP request packet matches the IP address of the router's
 * interface. If they match, it constructs an ARP reply packet with the appropriate fields
 * filled in (including MAC addresses, ARP op code, and IP addresses) and sends the reply.
 * If the IP addresses do not match, the packet is dropped.
 *
 */
void handle_arp_request(struct sr_instance *sr, struct sr_arphdr *hdr, char *interface, int ips_same)
{
    struct sr_if *iface = sr_get_interface(sr, interface);

    if (ips_same)
    {
        uint8_t *reply = (uint8_t *)malloc(sizeof(struct sr_ethernet_hdr) + sizeof(struct sr_arphdr));
        struct sr_ethernet_hdr *eth_hdr = (struct sr_ethernet_hdr *)reply;
        struct sr_arphdr *arp_hdr = (struct sr_arphdr *)(reply + sizeof(struct sr_ethernet_hdr));

        // mark as reply
        arp_hdr->ar_op = ntohs(2);
        // reverse sender and receiver
        arp_hdr->ar_sip = hdr->ar_tip;
        arp_hdr->ar_tip = hdr->ar_sip;
        memcpy(arp_hdr->ar_sha, iface->addr, ETHER_ADDR_LEN);
        memcpy(arp_hdr->ar_tha, hdr->ar_sha, ETHER_ADDR_LEN);

        // fill in other fields
        arp_hdr->ar_hrd = hdr->ar_hrd;
        arp_hdr->ar_pro = hdr->ar_pro;
        arp_hdr->ar_hln = hdr->ar_hln;
        arp_hdr->ar_pln = hdr->ar_pln;

        // fill in ethernet header
        memcpy(eth_hdr->ether_shost, arp_hdr->ar_sha, ETHER_ADDR_LEN);
        memcpy(eth_hdr->ether_dhost, arp_hdr->ar_tha, ETHER_ADDR_LEN);
        eth_hdr->ether_type = htons(0x0806);

        /* send the packet */
        sr_send_packet(sr, reply, sizeof(struct sr_ethernet_hdr) + sizeof(struct sr_arphdr), interface);
    }
}

/**
 * Method: handle_arp_reply(struct sr_instance *sr, struct sr_arphdr *hdr, char *interface, int ips_same)
 * Scope:  Global
 *
 * Handle received ARP reply packet.
 *
 * When an ARP reply packet is received in response to an ARP request, this function
 * parses the ARP reply packet and updates the ARP cache with the sender's MAC address.
 * It then checks if there are any pending packets waiting for this ARP reply and sends them.
 *
 */
void handle_arp_reply(struct sr_instance *sr, struct sr_arphdr *hdr, char *interface, int ips_same)
{
    if (ips_same)
    {
        // insert into ARP cache
        struct sr_arpreq *arp_req = sr_arpcache_insert(&sr->cache, hdr->ar_sha, ntohl(hdr->ar_sip));

        /* iterate through all of the waiting packets and send them */
        struct sr_packet *curr = arp_req->packets;
        while (curr)
        {
            // update destination MAC
            struct sr_ethernet_hdr *curr_eth_hdr = (struct sr_ethernet_hdr *)curr->buf;
            memcpy(curr_eth_hdr->ether_dhost, hdr->ar_sha, ETHER_ADDR_LEN);
            sr_send_packet(sr, curr->buf, curr->len, curr->iface);
            curr = curr->next;
        }
        sr_arpreq_destroy(&sr->cache, arp_req);
    }
}

/**
 * Method: handle_arp_packet(struct sr_instance *sr,uint8_t *packet,char *interface, int ips_same)
 * Scope:  Global
 *
 * Handle incoming ARP request/reply packet.
 *
 * This function receives an ARP packet, determines its operation type (Request or Reply),
 * and invokes the appropriate handler (handle_arp_request or handle_arp_reply) based on the type.
 * It plays a central role in processing ARP packets within the router.
 *
 */
void handle_arp_packet(struct sr_instance *sr, uint8_t *packet, char *interface, int ips_same)
{
    struct sr_arphdr *arp_hdr = (struct sr_arphdr *)packet;
    if (ntohs(arp_hdr->ar_op) == ARP_REQUEST)
    {
        // printf("Received ARP Request Packet\n");
        handle_arp_request(sr, arp_hdr, interface, ips_same);
    }
    else if (ntohs(arp_hdr->ar_op) == ARP_REPLY)
    {
        // printf("Received ARP Reply Packet\n");
        handle_arp_reply(sr, arp_hdr, interface, ips_same);
    }
    else
    {
        printf("Received invalid OP code of ARP packet\n");
    }
}

/**
 * Method: process_icmp_request(struct sr_instance *sr, uint8_t *packet, int icmp_len, char *interface)
 * Scope:  Global
 *
 * Process incoming ICMP request packet and send a corresponding ICMP echo reply.
 *
 * This function handles incoming ICMP request packets, verifies their correctness, and constructs and sends
 * an ICMP echo reply. It involves calculating and updating checksums, constructing the reply packet, and sending
 * it back to the original sender.
 *
 */
void process_icmp_request(struct sr_instance *sr, uint8_t *packet, int icmp_len, char *interface)
{

    // parse packet
    struct sr_ethernet_hdr *eth_hdr = (struct sr_ethernet_hdr *)packet;
    struct ip *ip_hdr = (struct ip *)(packet + sizeof(struct sr_ethernet_hdr));
    uint8_t *icmp_packet = packet + sizeof(struct sr_ethernet_hdr) + sizeof(struct ip);
    struct sr_icmp_hdr *icmp_hdr = (struct sr_icmp_hdr *)icmp_packet;

    if (!(icmp_hdr->icmp_type == ICMP_REQUEST_TYPE && icmp_hdr->icmp_code == 0))
    {
        printf("This is not an ICMP Request. Returning...");
        return;
    }

    // Calculate the checksum for the IP header
    u_short old_cksum = ip_hdr->ip_sum; // Save the original checksum
    ip_hdr->ip_sum = 0;                 // Set the checksum field to 0 before calculating

    // Calculate the checksum over the ICMP (excluding checksum field)
    uint16_t calculated_cksum = icmp_cksum(icmp_hdr, icmp_len);

    printf("\n Original Checksum:  %d, new checksum:  %u \n", old_cksum, calculated_cksum);

    printf("ICMP Request Packet received\n");

    // construct ICMP reply
    uint8_t *reply = (uint8_t *)malloc(sizeof(struct sr_ethernet_hdr) + ntohs(ip_hdr->ip_len));
    struct sr_ethernet_hdr *reply_eth_hdr = (struct sr_ethernet_hdr *)reply;
    struct ip *reply_ip_hdr = (struct ip *)(reply + sizeof(struct sr_ethernet_hdr));
    struct sr_icmp_hdr *reply_icmp_hdr = (struct sr_icmp_hdr *)(reply + sizeof(struct sr_ethernet_hdr) + sizeof(struct ip));

    // swap the ethernet host fields
    memcpy(reply_eth_hdr->ether_dhost, eth_hdr->ether_shost, ETHER_ADDR_LEN);
    memcpy(reply_eth_hdr->ether_shost, eth_hdr->ether_dhost, ETHER_ADDR_LEN);
    reply_eth_hdr->ether_type = htons(0x0800); // mark as IP packet

    // fill ip header
    reply_ip_hdr->ip_v = 4;
    reply_ip_hdr->ip_hl = 5;
    reply_ip_hdr->ip_tos = ip_hdr->ip_tos;
    reply_ip_hdr->ip_off = htons(IP_DF);
    reply_ip_hdr->ip_len = htons((uint16_t)sizeof(struct ip) + icmp_len);
    reply_ip_hdr->ip_id = htons(IP_ID++);
    reply_ip_hdr->ip_ttl = 64;
    reply_ip_hdr->ip_p = 0x0001;
    reply_ip_hdr->ip_src = ip_hdr->ip_dst;
    reply_ip_hdr->ip_dst = ip_hdr->ip_src;

    // fill icmp header to indicate echo reply
    reply_icmp_hdr->icmp_type = 0;
    reply_icmp_hdr->icmp_code = 0;

    // copy the ICMP data(payload) to the new one
    memcpy(((uint8_t *)reply_icmp_hdr) + sizeof(struct sr_icmp_hdr), ((uint8_t *)icmp_hdr) + sizeof(struct sr_icmp_hdr),
           icmp_len - sizeof(struct sr_icmp_hdr));

    // update checksum
    reply_ip_hdr->ip_sum = 0;
    reply_ip_hdr->ip_sum = icmp_cksum(reply_ip_hdr, sizeof(struct ip));
    reply_icmp_hdr->icmp_sum = 0;
    reply_icmp_hdr->icmp_sum = icmp_cksum(reply_icmp_hdr, icmp_len);

    // send back to original sender
    sr_send_packet(sr, reply, sizeof(struct sr_ethernet_hdr) + ntohs(reply_ip_hdr->ip_len), interface);
    printf("Sucessfully sent ICMP echo reply\n");

    // drop reply packet
}

/**
 * Method: handle_ip_packet(struct sr_instance *sr, uint8_t *packet, char *interface, unsigned int length)
 * Scope:  Global
 *
 * Handle incoming IP packet, performing forwarding or processing based on the destination IP address.
 *
 * This function processes incoming IP packets, either forwarding them to the appropriate next hop or handling them
 * locally if the destination IP matches one of the router's interfaces. It decrements the Time-to-Live (TTL) field,
 * checks and updates the checksum, and makes forwarding decisions based on the routing table and ARP cache.
 *
 */
void handle_ip_packet(struct sr_instance *sr, uint8_t *packet, char *interface, unsigned int length)
{
    // Parse the IP header
    struct ip *ip_hdr = (struct ip *)(packet + sizeof(struct sr_ethernet_hdr));
    int ip_len = ntohs(ip_hdr->ip_len); // total length of IP packet
    int len = ip_hdr->ip_hl * 4;

    /**
     * Checking if the IP packet destination mateches the IPs of any of the routers.
     */
    bool match = pktip_matcher(sr, ip_hdr);

    /* Process ICMP is the destination IP is same as the IP of this router*/
    if (pktip_matcher(sr, ip_hdr))
    {
        printf("\n IP matched... %d\n", match);
        if (ip_hdr->ip_p == IPPROTO_ICMP)
        {
            printf("ICMP Packet destined for this router detected\n");
            process_icmp_request(sr, packet, ip_len - sizeof(struct ip), interface);
            return;
        }
    }

    /* Ip forwarding if the destination IP in the packet is not of this router */
    printf("\n Ip forwarding... \n");

    /* Decrement TTL by 1*/
    printf("TTL decremented...\n");
    --ip_hdr->ip_ttl;

    uint8_t pkt_ttl = ip_hdr->ip_ttl;
    if (ip_hdr->ip_ttl <= 0)
    {
        printf("Discard the packet as the TTL goes to 0\n");
        return;
    }
    else
    {
        printf("TTL value: %u \n", ip_hdr->ip_ttl);
        // Calculate the checksum for the IP header
        ip_hdr->ip_sum = 0; // Set the checksum field to 0 before calculating

        // Calculate the checksum over the IP header (excluding checksum field)
        ip_hdr->ip_sum = chksum((void *)ip_hdr, ip_hdr->ip_hl * 4 / 2);
        printf("check sum %u\n", ip_hdr->ip_sum);
        struct sr_rt *routing_table = find_rt(sr, (uint32_t)ip_hdr->ip_dst.s_addr);
        printf("Found");
        uint32_t next_hop = ntohl(routing_table->gw.s_addr);
        struct sr_rt *default_route = NULL;

        if (routing_table == NULL)
        {
            printf("Discard the packet as the destination of the packet is Unreachable.\n");
            return;
        }
        else if (next_hop == 0)
        {
            printf("\nNext hop is destination, use default route... \n");
            default_route = sr->routing_table;
            next_hop = ntohl((uint32_t)ip_hdr->ip_dst.s_addr); // set next hop as target IP directly
        }
        sr_print_routing_entry(routing_table);
        printf("\nFinal Next hop is %u\n", next_hop);
        struct sr_ethernet_hdr *eth_hdr = (struct sr_ethernet_hdr *)packet;
        eth_hdr->ether_type = htons(ETHERTYPE_IP);
        memcpy(eth_hdr->ether_shost, sr_get_interface(sr, routing_table->interface)->addr, ETHER_ADDR_LEN);

        /* use ARP to look up the dest MAC */
        struct sr_arpentry *arp_checking = sr_arpcache_lookup(&sr->cache, next_hop);
        if (arp_checking == NULL)
        {
            /* no ARP entry found, add the packet to the queue */
            struct sr_arpreq *arp_request = sr_arpcache_insert_request(&sr->cache, next_hop, packet, sizeof(struct ip) + ip_len, routing_table->interface);
            printf("No ARP entry found, added to queue...\n");

            /* If the request for this IP hasn't been sent already, send it immediately */
            if (arp_request->count <= 0)
            {
                printf("First entry for this arp req, sent ARP request\n");
                send_arp_request(sr, next_hop, routing_table->interface);
                arp_request->sent = time(NULL);
                arp_request->count++;
            }

            return;
        }
        else
        {
            struct sr_if *iface = sr_get_interface(sr, routing_table->interface);
            /* ARP found, forward the IP Packet */
            memcpy(eth_hdr->ether_dhost, arp_checking->mac, ETHER_ADDR_LEN);
            memcpy(eth_hdr->ether_shost, iface->addr, sizeof(eth_hdr->ether_shost));
            sr_send_packet(sr, (uint8_t *)packet, sizeof(struct sr_ethernet_hdr) + ip_len, routing_table->interface);
            printf("Found ARP entry, forwarded immediately\n");
        }
    }
}

/**---------------------------------------------------------------------
 * Method: sr_handlepacket(uint8_t* p,char* interface)
 * Scope:  Global
 *
 * This method is called each time the router receives a packet on the
 * interface.  The packet buffer, the packet length and the receiving
 * interface are passed in as parameters. The packet is complete with
 * ethernet headers.
 *
 * Note: Both the packet buffer and the character's memory are handled
 * by sr_vns_comm.c that means do NOT delete either.  Make a copy of the
 * packet instead if you intend to keep it around beyond the scope of
 * the method call.
 *
 *---------------------------------------------------------------------*/

void sr_handlepacket(struct sr_instance *sr,
                     uint8_t *packet /* lent */,
                     unsigned int len,
                     char *interface /* lent */)
{
    /* REQUIRES */
    assert(sr);
    assert(packet);
    assert(interface);

    struct sr_arpcache *cache = &(sr->cache);
    struct sr_arphdr *arp_hdr = (struct sr_arphdr *)(packet + sizeof(struct sr_ethernet_hdr));
    struct sr_ethernet_hdr *eth_hdr = (struct sr_ethernet_hdr *)packet;

    unsigned char vrhost[ETHER_ADDR_LEN]; // MAC address of this router
    struct sr_if *if_packet = 0;
    struct in_addr ip_vrhost; // myself
    if_packet = sr_get_interface(sr, interface);
    ip_vrhost.s_addr = if_packet->ip;
    memcpy(vrhost, if_packet->addr, ETHER_ADDR_LEN); // assign MAC address of router
    int ips_same;

    printf("\n Type of Packet: %d, ARP: %d, IP: %d\n", ntohs(eth_hdr->ether_type), ETHERTYPE_ARP, ETHERTYPE_IP);
    if (ntohs(eth_hdr->ether_type) == ETHERTYPE_ARP)
    {
        ips_same = arp_hdr->ar_tip == if_packet->ip;

        // handle ARP request or ARP reply packet
        printf("ARP packet received...\n");

        handle_arp_packet(sr, packet + sizeof(struct sr_ethernet_hdr), interface, ips_same);
    }

    if (ntohs(eth_hdr->ether_type) == ETHERTYPE_IP)
    {
        printf("IP packet received...\n");
        handle_ip_packet(sr, packet, interface, len);
    }

} /* end sr_ForwardPacket */
