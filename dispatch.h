#ifndef CS241_DISPATCH_H
#define CS241_DISPATCH_H

#include <pcap.h>
#include <pthread.h>
#include "Queue.h"

void dispatch(unsigned char * user_data, const struct pcap_pkthdr *header, const unsigned char *packet);
void setup_threads(void);
void complete_threads(void);

// initialising the mutex and condition variables
extern pthread_mutex_t queue_mutex;
extern pthread_cond_t queue_cond; 

void *worker_thread(void *arg);
void enqueue_task(const struct pcap_pkthdr *header, const unsigned char * packet);
struct task_t  *dequeue_task();

#endif
