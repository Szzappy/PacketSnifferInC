#include "sniff.h"
#include <stdio.h>
#include <stdlib.h>
#include <pcap.h>
#include <netinet/if_ether.h>
#include <signal.h>
#include <unistd.h>
#include "LinkedList.h"
#include <string.h>
#include <pthread.h>
#include "dispatch.h"

/*
sniff.c

This file is responsible for capturing packets and then delivering them to dispatch as well as 
handling the case of a SIGINT being inputted and then gracefully terminating everything and finally
outputting a report. The methods that are involved in modifying the variables each have their own
mutex locks so that different threads could access different variables at the same time rather than
having a single mutex lock in analysis.c which would mean that all variable are locked. Here we can 
also see that the threaded code setup_threads() and complete_threads() are at the start and end of 
sniff and handle all logic related to setting up and joining/completing the threads.
*/


volatile int syn_packets_sniffed = 0;
volatile int arp_responses = 0;
volatile int bbc_count = 0;
volatile int google_count = 0;
struct linked_list * list;
pcap_t * pcap_handle;

pthread_mutex_t syn_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t arp_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t bbc_mutex = PTHREAD_MUTEX_INITIALIZER;
pthread_mutex_t google_mutex = PTHREAD_MUTEX_INITIALIZER;

void handler(int sig)
{
  pcap_breakloop(pcap_handle); // Stop the loop
}

// add an ip address to a linked list
// also increment the number of syn packets sniffed in total
void add_to_syn_list(int item)
{
  pthread_mutex_lock(&syn_mutex);
  syn_packets_sniffed++;
  append_int(list, item);
  pthread_mutex_unlock(&syn_mutex);
}

// increment the number of arp responses detected
void increment_arp_responses()
{
  pthread_mutex_lock(&arp_mutex);
  arp_responses++;
  pthread_mutex_unlock(&arp_mutex);
}

// increment the number of blacklisted bbc requests
void increment_bbc_count()
{
  pthread_mutex_lock(&bbc_mutex);
  bbc_count++;
  pthread_mutex_unlock(&bbc_mutex);
}

// increment the number of google blacklist requests
void increment_google_count()
{
  pthread_mutex_lock(&google_mutex);
  google_count++;
  pthread_mutex_unlock(&google_mutex);
}

// Application main sniffing loop
void sniff(char *interface, int verbose) 
{
  signal(SIGINT, handler);

  // sets up the threads
  setup_threads();

  list = malloc(sizeof(struct linked_list));
  init_linked_list(list);
  char errbuf[PCAP_ERRBUF_SIZE];

  // Open the specified network interface for packet capture. pcap_open_live() returns the handle to be used for the packet
  // capturing session. check the man page of pcap_open_live()
  pcap_handle = pcap_open_live(interface, 4096, 1, 1000, errbuf);

  if (pcap_handle == NULL) 
  {
    fprintf(stderr, "Unable to open interface %s\n", errbuf);
    exit(EXIT_FAILURE);
  } 
  else 
  {
    printf("SUCCESS! Opened %s for capture\n", interface);
  }

  // run pcap loop with verbose flag
  pcap_loop(pcap_handle, 0, dispatch, (unsigned char *)&verbose);

  // join the threads back up
  complete_threads();

  pcap_close(pcap_handle);

  // finds the unique ip addresses
  int unique_ips = clear_list(list);

  // print out report
  printf("\nIntrusion Detection Report\n");
  printf("%d SYN packets detected from %d different IPs (syn attack)\n", syn_packets_sniffed, unique_ips);
  printf("%d ARP responses (cache poisoning)\n", arp_responses);
  printf("%d URL Blacklist violations (%d google and %d bbc)\n", bbc_count + google_count, google_count, bbc_count);

  // free linked lsit memory
  free(list);
  
  exit(0);
}