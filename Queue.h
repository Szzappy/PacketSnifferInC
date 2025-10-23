#ifndef CS241_QUEUE_H
#define CS241_QUEUE_H

#include <pcap.h>

// stores a packet and its header (used in dispatch)
struct task_t{
    const unsigned char * packet;
    struct pcap_pkthdr header;
} ;

struct node{ // data structure for each node
  struct task_t * item;
  struct node *next;
};

struct queue{ // data structure for queue
  struct node *head;
  struct node *tail;
};

struct queue *create_queue(void);

int isempty(struct queue *q);

void enqueue(struct queue *q, struct task_t * item);

void dequeue(struct queue *q);

void destroy_queue(struct queue *q);

#endif