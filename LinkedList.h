#ifndef CS241_LINKEDLIST_H
#define CS241_LINKEDLIST_H

struct element {
  struct element * next;
  int data; 
};

struct linked_list 
{
  struct element * head;
};

int checkAlreadyExists(struct linked_list * list, int data);
int remove_head(struct linked_list * list);
void append_int(struct linked_list * list, int val);
int clear_list(struct linked_list * list);
void init_linked_list(struct linked_list * list);

#endif