#include "analysis.h"
#include <stdio.h>
#include <pcap.h>
#include <netinet/if_ether.h>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <arpa/inet.h> 
#include "sniff.h"
#include <string.h>
#include <stdlib.h>

/*
analysis.c

This file is responsible for analysing packets and checking for specific network attacks. The first
of these is the SYN attacks which is done by first capturing the tcp header by indexing through
the ethernet and then ip headers and then checking if the flag in the packet is equal to that of 
TH_SYH (syn flag). If this is the case then that specific IP address will be added to the linked
list where a check will occur that makes sure that the IP address is indeed unique and if so then
it will add it, if not then it won't. The number of SYN packets sniffed will also be incremented.
The ARP attack is more simple in the sense that the solution only requires access to the ethernet
header and then accessing the arp header from that and then checking if is an arp reply.
Finally with the blacklisting, the main challenge is actually extracting the 'http header' or 
payload from the tcp data section which, if it's a request, is marked with a GET request.
Then the key is to search for the end of the header and then determine the length of the http
header. After that, the header is transferred into the http_header variable and returned where
we use strstr to check if it's being addressed to the bbc or google or neither and then print out
the appropriate response and if it ise to one fo the two blacklisted sites then we increment the
respective variable and free the http_header.
*/

// responsible for extracting the tcp data section and then storing it as string (http header)
char * extract_http_header(const unsigned char * data, unsigned int data_length) 
{
  // marks the start of the http header
  const char * header_start = "GET ";

  // if it is a GET request
  if (strncmp((const char *)data, header_start, 4) == 0) 
  {
    // marks the end of the http header
    const char * header_end = "\r\n\r\n";
    int end_pos = 0;
    
    // get the length of the http header
    for (unsigned int i = 0; i < data_length - 3; i++)
    {
      if (strncmp((const char *)(data + i), header_end, 4) == 0) 
      {
        end_pos = i + 4;
        break;
      }
    }

    // extract the http header and then return it (add a null terminator as it must be turned into a string)
    if (end_pos > 0) 
    {
      char * http_header = (char *)malloc(end_pos + 1);

      // copy the data in 'data' into the http_header
      memcpy(http_header, data, end_pos);

      // add null terminator as we want a string
      http_header[end_pos] = '\0';

      return http_header;
    }
  }
  return NULL;
}

void analyse(struct pcap_pkthdr *header, const unsigned char *packet)          
{
  // extract the appropriate headers
  struct ether_header * eth_header = (struct ether_header *) packet; 
  struct iphdr * ip_header = (struct iphdr *) (packet + sizeof(struct ether_header));
  struct tcphdr * tcp_header = (struct tcphdr *) (packet + sizeof(struct ether_header) + (ip_header->ihl * 4));

  // SYN ATTACK - Check if only the SYN flag ahs been set and then add that ip address to our linked list (checks if it's unique)
  if (tcp_header->th_flags == TH_SYN)
  {
    add_to_syn_list(ntohl(ip_header->saddr));
  }

  // ARP POISONING ATTACK - Check if the ethernet header is an arp packet
  if (ntohs(eth_header->ether_type) == ETH_P_ARP)
  {
    // get the arp packet from the ethernet header
    struct ether_arp * arp_packet = (struct ether_arp *)(packet + sizeof(struct ether_header));

    // check if it's an arp reply and not a request
    if (ntohs(arp_packet->ea_hdr.ar_op) == ARPOP_REPLY)
    {
      increment_arp_responses();
    }
  }
  
  //Blacklisted URLs - only happens if the destination port is 80
  if (ntohs(tcp_header->th_dport) == 80)
  {
    // used to find length of the data
    unsigned int tcp_header_length = tcp_header->th_off * 4; 
    unsigned char * data = (unsigned char *)(packet + 14 + (ip_header->ihl * 4) + tcp_header_length);
    unsigned int data_length = header->len - (14 + (ip_header->ihl * 4) + tcp_header_length);
    
    // extract the http header from the tcp header 
    char * http_header = extract_http_header(data, data_length);

    // if there is an http header and it is a GET request, print out the details if it was sent to bbc or google
    if (http_header != NULL) 
    {
      printf("==============================\n");
      if (strstr(http_header, "www.bbc.co.uk") != NULL)
      {
        printf("Blacklisted URL violation detected\n");
        printf("Source IP address: %s\n", inet_ntoa(*(struct in_addr *)&(ip_header->saddr)));
        printf("Destination IP address: %s (bbc)\n", inet_ntoa(*(struct in_addr *)&(ip_header->daddr)));
        increment_bbc_count();
      }
      else if (strstr(http_header, "www.google.co.uk") != NULL)
      {
        printf("Blacklisted URL violation detected\n");
        printf("Source IP address: %s\n", inet_ntoa(*(struct in_addr *)&(ip_header->saddr)));
        printf("Destination IP address: %s (google)\n", inet_ntoa(*(struct in_addr *)&(ip_header->daddr)));
        increment_google_count();
      }
      printf("==============================\n");

      // free the memory allocated towards the http header
      free(http_header);
    }
  }
}

