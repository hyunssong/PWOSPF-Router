/************************
 * File: sr_arpcache.c
 * Date: Sat Oct 7 2023
 * Authors: Rupal Jain, Sarah Hyunju Song
 * Contact: jainrupal@arizona.edu, hyunjusong@arizona.edu 
 *
 * Description:
 *
 * This file contains the implementation of the ARP cache. 
 * It includes the functionality to insert entries into the cache,
 * and periodically discard the content after 10 seconds using a thread.
 *
 *
 ************************/

#include <netinet/in.h>
#include <stdlib.h>
#include <stdio.h>
#include <time.h>
#include <unistd.h>
#include <pthread.h>
#include <sched.h>
#include <string.h>
#include <sys/time.h>
#include "sr_arpcache.h"
#include "sr_router.h"
#include "sr_if.h"
#include "sr_protocol.h"

/* Find if matching MAC address exists in the ARP cache for the given IP */
struct sr_arpentry *sr_arpcache_lookup(struct sr_arpcache *cache, uint32_t ip) {
    pthread_mutex_lock(&(cache->lock));

    struct sr_arpentry *curr = NULL, *copy = NULL;

    int i = 0; 
    while (i < SR_ARPCACHE_SIZE) {
        if ((cache->entries[i].valid) && (cache->entries[i].ip == ip)) {
            curr = &(cache->entries[i]);
            copy = (struct sr_arpentry *) malloc(sizeof(struct sr_arpentry));
            memcpy(copy, curr, sizeof(struct sr_arpentry));
            break;
        }
        i++;
    }

    pthread_mutex_unlock(&(cache->lock));

    return copy;
}

struct sr_arpreq *create_and_insert_arpreq(struct sr_arpcache *cache, uint32_t ip) {
    struct sr_arpreq *req = cache->requests;

    // Find where to insert
    while (req) {
        if (req->ip == ip) {
            break;
        }
        req = req->next;
    }

    // Create linked list when it does not exist
    if (!req) {
        req = (struct sr_arpreq *)calloc(1, sizeof(struct sr_arpreq));
        req->ip = ip;
        req->next = cache->requests;
        cache->requests = req;
    }

    return req;
}

/* Add request to the ARP Cache request queue. */
struct sr_arpreq *sr_arpcache_insert_request(struct sr_arpcache *cache,
                                       uint32_t ip,
                                       uint8_t *packet,     
                                       unsigned int packet_len,
                                       char *iface)
{
    pthread_mutex_lock(&(cache->lock));
    // find where to insert
    struct sr_arpreq *req = create_and_insert_arpreq(cache, ip);

    // add packet to linkedlist 
    if (req && packet && packet_len && iface) {
        struct sr_packet *new = (struct sr_packet *)malloc(sizeof(struct sr_packet));
        new->buf = (uint8_t *)malloc(packet_len);
        memcpy(new->buf, packet, packet_len);
        new->len = packet_len;
		new->iface = (char *)malloc(SR_IFACE_NAMELEN);
        strncpy(new->iface, iface, SR_IFACE_NAMELEN);
        // insert 
        new->next = req->packets;
        req->packets = new;
    }

    pthread_mutex_unlock(&(cache->lock));

    return req;
}

struct sr_arpreq* cleanup_resolved_requests(struct sr_arpcache *cache, uint32_t ip){
    struct sr_arpreq *req = cache->requests;
    struct sr_arpreq *prev = NULL, *next = NULL; 
    while (req) {
        if (req->ip == ip) {           
            // found buffered requests
            if (prev) {
                next = req->next;
                prev->next = next;
            } 
            else {
                next = req->next;
                cache->requests = next;
            }

            break;
        }
        prev = req;
        req = req->next;
    }
    return req;
}

/* Add IP to MAC mapping entry to the ARP cache. */
struct sr_arpreq *sr_arpcache_insert(struct sr_arpcache *cache,
                                     unsigned char *mac,
                                     uint32_t ip)
{
    pthread_mutex_lock(&(cache->lock));

    struct sr_arpreq* req = cleanup_resolved_requests(cache,ip);

    int i = 0 ; 
    int exists = 0; 
    while (i < SR_ARPCACHE_SIZE) {
        if (cache->entries[i].ip == ip){
            //printf("Already exists in ARP Cache\n");
            exists = 1;
            break;
        }
        if (!(cache->entries[i].valid)){
            break;
        }
        i ++;
    }
    // add to ARP cache the IP:MAC address mapping
    if (i < SR_ARPCACHE_SIZE && !exists) {
        memcpy(cache->entries[i].mac, mac, 6);
        cache->entries[i].ip = ip;
        cache->entries[i].added = time(NULL);
        cache->entries[i].valid = 1; // mark valid
        
    }
    
    pthread_mutex_unlock(&(cache->lock));
    return req;
}


/* Destroy the buffered request in the ARP Cache */
void sr_arpreq_destroy(struct sr_arpcache *cache, struct sr_arpreq *entry) {
    pthread_mutex_lock(&(cache->lock));
    if (!entry) {
        pthread_mutex_unlock(&(cache->lock));
        return;
    }

    struct sr_arpreq *req = cache -> requests;
    struct sr_arpreq *prev = NULL, *next = NULL; 
    while (req) {
        if (req == entry) {                
            if (prev) {
                next = req->next;
                prev->next = next;
            } 
            else {
                // empty head
                next = req->next;
                cache->requests = next;
            }

            break;
        }
        prev = req;
        req = req->next;
    }
    // free memory
    struct sr_packet *pkt = entry->packets;
    struct sr_packet *nxt;
    while (pkt) {
        nxt = pkt->next; // store old
        if (pkt->iface) {
            free(pkt->iface);
        }
        if (pkt->buf) {
            free(pkt->buf);
        }
        free(pkt);
        pkt = nxt;
    }
    free(entry);
   
    pthread_mutex_unlock(&(cache->lock));
}


/* Initialize ARP Cache, return 0 when no error. */
int sr_arpcache_init(struct sr_arpcache *cache) {  
    srand(time(NULL));
    // initialize
    memset(cache->entries, 0, sizeof(cache->entries));
    cache->requests = NULL;
    // thread setup
    pthread_mutexattr_init(&(cache->attr));
    pthread_mutexattr_settype(&(cache->attr), PTHREAD_MUTEX_RECURSIVE);
    return pthread_mutex_init(&(cache->lock), &(cache->attr));
}

/* Destroys cache and the lock, returns 0 when no error. */
int sr_arpcache_destroy(struct sr_arpcache *cache) {
    return pthread_mutex_destroy(&(cache->lock)) && pthread_mutexattr_destroy(&(cache->attr));
}

/* Thread that where cleaning is invoked every  ALIVE_TIME seconds.
Cleans up the ARP cache by removing the entries existing in the cache. */
void *sr_arpcache_cleanup(void *sr_ptr) {
    struct sr_instance *sr = sr_ptr;
    struct sr_arpcache *cache = &(sr->cache);
    // run thread 
    while (1) {
        sleep(SR_ARPCACHE_ALIVE_TIME);
        pthread_mutex_lock(&(cache->lock));
        // empty the ARP Cache stored entires content
        memset(cache->entries, 0, sizeof(cache->entries));
        struct timeval clean_time;
        gettimeofday(&clean_time, NULL);
        //printf("Cleaned ARP Cache at: %ld seconds %ld microseconds\n", clean_time.tv_sec, clean_time.tv_usec);
        pthread_mutex_unlock(&(cache->lock));
    }

    return NULL;
}