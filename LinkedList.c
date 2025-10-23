#include <stdbool.h>
#include "LinkedList.h"                              
#include <stdio.h>
#include <stdlib.h>

// used to check if an ip address is already inside the linked list
int checkAlreadyExists(struct linked_list * list, int data)
{
  struct element * elem = list->head;

  while (elem->next != NULL)
  {
    // if the ip address of a node is the same as the one we want to insert, stop it
    if (elem->data == data)
    {
      return 1;
    }
    elem = elem->next;
  }


  // if the ip address is unique, add it
  return 0;
}

// removes the head node (used to clear the linked list)
int remove_head(struct linked_list * list) 
{
  struct element * elem = list->head;
  if (elem) 
  {
    int result = elem->data;
    list->head = elem->next;
    free(elem);
    return result;
  } else {
    return 0;
  }
}

void append_int(struct linked_list * list, int val) 
{
  // Create a new element to append to the list
  struct element * elem = malloc(sizeof(struct element));
  elem->data = val;
  elem->next = NULL;


  if (list->head == NULL) 
  {
    // if the list is empty, set the new item as the head
    list->head = elem;
  } 
  else 
  {
    // if the ip address is not unique, then free the memory and don't add it into the list
    if (checkAlreadyExists(list, val) == 1)
    {
      free(elem);
      return;
    }
    // List already contains some items, so add ours to the last one
    struct element * tail = list->head;
    while (tail->next != NULL) 
    {
    // Keep going down the list until next is null, meaning we are at the end.
      tail = tail->next;
    }
    tail->next = elem;
  }
}

// removes all of items from the linked list and count the number of items in it
int clear_list(struct linked_list * list)
{
  int size = 0;

  while (list->head != NULL) 
  {
    remove_head(list);
    size++;
  }
  
  return size;
}

// initialise the head of the linked list
void init_linked_list(struct linked_list * list) 
{
    list->head = NULL; 
}