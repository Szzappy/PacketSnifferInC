#include <stdio.h>
#include <stdlib.h>
#include "Queue.h"

// creates the queue
struct queue *create_queue(void)
{
  struct queue *q=(struct queue *)malloc(sizeof(struct queue));
  
  q->head=NULL;
  q->tail=NULL;

  return(q);
}

//destroys the queue and frees the memory
void destroy_queue(struct queue *q)
{  
  while(!isempty(q))
  {
    dequeue(q);
  }

  free(q);
}

// check if the queue is empty
int isempty(struct queue *q)
{
  return(q->head==NULL);
}

// adds an item to the back of the queue
void enqueue(struct queue *q, struct task_t * item)
{
  // create new node
  struct node *new_node=(struct node *)malloc(sizeof(struct node));

  // fill struct values
  new_node->item=item;
  new_node->next=NULL;

  // set the new node to be the head and tail if the queue is empty, if not then set it to be only the tail
  if(isempty(q))
  {
    q->head=new_node;
    q->tail=new_node;
  }
  else
  {
    q->tail->next=new_node;
    q->tail=new_node;
  }
}

// Dequeues a the head node
void dequeue(struct queue *q)
{ 
  struct node *head_node;

  if(isempty(q))
  {
    printf("Error: attempt to dequeue from an empty queue");
  }
  else
  {
    head_node=q->head;
    q->head=q->head->next;

    if(q->head==NULL)
      q->tail=NULL;

    free(head_node);
  }
}