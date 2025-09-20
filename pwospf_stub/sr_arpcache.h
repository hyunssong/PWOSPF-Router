/************************
 * File: sr_arpcache.h
 * Date: Sat Oct 7 2023
 * Authors: Rupal Jain, Sarah Hyunju Song
 * Contact: jainrupal@arizona.edu, hyunjusong@arizona.edu 
 *
 * Description:
 *
 * This header file contains the constants and the functions used to implement the ARP cache. 
 * It declares the data type that represents the ARP cache and its content, which is 
 * the queue of ARP requests that are buffered and the entry of IP and MAC address pair that 
 * has been learned from incoming ARP reply. 
 * It also includes the functionality to insert entries into the cache, and periodically discards the content after 10 seconds using a thread.
 *
 *
 ************************/
#ifndef SR_ARPCACHE_H
#define SR_ARPCACHE_H

#include <inttypes.h>
#include <time.h>
#include <pthread.h>
#include "sr_if.h"

#define SR_ARPCACHE_SIZE    100  
#define SR_ARPCACHE_ALIVE_TIME   10.0

struct sr_packet {
    uint8_t *buf;
    unsigned int len;       
    char *iface;           
    struct sr_packet *next;
};

struct sr_arpentry {
    unsigned char mac[6]; 
    uint32_t ip;               
    time_t added;         
    int valid;
};

struct sr_arpreq {
    uint32_t ip;
    time_t sent;                
    uint32_t count;   
    struct sr_packet *packets; // buffered packets
    struct sr_arpreq *next; 
};

struct sr_arpcache {
    struct sr_arpentry entries[SR_ARPCACHE_SIZE];
    struct sr_arpreq *requests;
    pthread_mutex_t lock;
    pthread_mutexattr_t attr;
};

struct sr_arpentry *sr_arpcache_lookup(struct sr_arpcache *cache, uint32_t ip);
struct sr_arpreq *sr_arpcache_insert_request(struct sr_arpcache *cache,uint32_t ip,uint8_t *packet,unsigned int packet_len,char *iface);
struct sr_arpreq *sr_arpcache_insert(struct sr_arpcache *cache,unsigned char *mac,uint32_t ip);
void sr_arpreq_destroy(struct sr_arpcache *cache, struct sr_arpreq *entry);
int   sr_arpcache_init(struct sr_arpcache *cache);
int   sr_arpcache_destroy(struct sr_arpcache *cache);
void *sr_arpcache_cleanup(void *cache_ptr);

#endif