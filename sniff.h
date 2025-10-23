#ifndef CS241_SNIFF_H
#define CS241_SNIFF_H

void add_to_syn_list(int item);
void increment_arp_responses();
void increment_bbc_count();
void increment_google_count();
void sniff(char *interface, int verbose);

#endif