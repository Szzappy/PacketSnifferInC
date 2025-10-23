#include <stdio.h>
#include <stdlib.h>
#include <pthread.h>
#include <pcap.h>

#include "analysis.h"
#include "dispatch.h"
#include "Queue.h"

/*
dispatch.c

This file is responsible for handling all of the threading logic (small amount in sniff.c with the
mutex locks). A task queue is created to store all of the packets in a structure called task_t
which stores both the header and the packet which are parameters of the dispatch function.
In here, worker threads are created and then placed into a threadpool of size 3 (seems ideal
given the system configurations). Packets are enqueued and dequeued using mutex locks so that
no race conditions can occur and potentially cause packet loss even in the event of a dispatch.
This file also contains the functions setup_threads() and complete_threads() which, as their names
imply, handle the setup of threading logic and teardown of threads respectively. Both of these 
methods are called in sniff.c at ehte start and end of the packet capturing session. This prevents
memory leaks and prevents the possiblility of orphan processes.
*/

// number of worker
#define WORKER_COUNT 6

// Mutex and condition variables are initalised here
pthread_mutex_t queue_mutex = PTHREAD_MUTEX_INITIALIZER; 
pthread_cond_t queue_cond = PTHREAD_COND_INITIALIZER;

// create the queue to store all of the packets that need analysing
struct queue *task_queue;

// stores all the worker threads
pthread_t workers[WORKER_COUNT];

// will be used to tell worker threads to gracefully terminate in the event of a SIGINT
volatile int sigint_pressed = 0;

void dispatch(unsigned char *user_data, const struct pcap_pkthdr *header, const unsigned char *packet) 
{
  int * verbose = (int *) user_data;

  if (*verbose) 
  {
    printf("Packet has been captured, dispatching to worker threads!\n");
  }

  // Enqueue the captured packet
  enqueue_task(header, packet);
}

// sets up the threads and adds them to the threadpool
void setup_threads() 
{
  // initialise the queue - dynamically allocates memory to it using malloc()
  task_queue = create_queue();

  // initialise the mutex condition variable and lock
  pthread_mutex_init(&queue_mutex, NULL);
  pthread_cond_init(&queue_cond, NULL);

  // create worker threads
  for (int i = 0; i < WORKER_COUNT; i++) {
  pthread_create(&workers[i], NULL, worker_thread, NULL);
  }
}

void complete_threads() 
{
  // signal workers that sigint has been presssed
  sigint_pressed = 1;

  // wake up all of the worker threads
  pthread_mutex_lock(&queue_mutex);
  pthread_cond_broadcast(&queue_cond);
  pthread_mutex_unlock(&queue_mutex);

  // Wait for all worker threads to finish
  for (int i = 0; i < WORKER_COUNT; i++) 
  {
    pthread_join(workers[i], NULL);
  }

  // cleanup the queue memory
  destroy_queue(task_queue);
}

void *worker_thread(void *arg) 
{
  while (1) 
  {
    pthread_mutex_lock(&queue_mutex);

    // wait for tasks or a SIGINT
    while (isempty(task_queue) && !sigint_pressed) 
    {
      pthread_cond_wait(&queue_cond, &queue_mutex);
    }

    // Check if queue is empty and a SIGINT has been inputted and if so exit the thread
    if (isempty(task_queue) && sigint_pressed) 
    {
      pthread_mutex_unlock(&queue_mutex);
      break; 
    }

    // Dequeue a task if the queue is not empty
    struct task_t *task = NULL;
    if (!isempty(task_queue)) 
    {
      task = (struct task_t *)task_queue->head->item;
      dequeue(task_queue);
    }
    pthread_mutex_unlock(&queue_mutex);

    // Analyse the packer
    if (task != NULL) 
    {
      analyse(&task->header, task->packet);

      // free the allocated memory for the task
      free(task);
    }
  }
  return NULL;
}

// Enqueues a new task
void enqueue_task(const struct pcap_pkthdr *header, const unsigned char *packet) 
{
  // allocate memory for the task
  struct task_t *new_task = (struct task_t *)malloc(sizeof(struct task_t));
  new_task->header = *header;
  new_task->packet = packet;
  
  // Add the task to the queue and signal a thread to wake up to process it
  // acquire a mutex lock so that only this method has access to the queue
  pthread_mutex_lock(&queue_mutex);
  enqueue(task_queue, new_task);
  pthread_cond_signal(&queue_cond);
  pthread_mutex_unlock(&queue_mutex);
}

// Dequeues a task
struct task_t *dequeue_task() 
{
  pthread_mutex_lock(&queue_mutex);

  // Wait if the queue is empty and there's no SIGINT
  while (isempty(task_queue) && !sigint_pressed) 
  {
    pthread_cond_wait(&queue_cond, &queue_mutex);
  }

  // Dequeue the task
  struct task_t *task = NULL;

  if (!isempty(task_queue))
  {
    // remove the task from the queue
    task = (struct task_t *)task_queue->head->item;
    dequeue(task_queue);
  }
  pthread_mutex_unlock(&queue_mutex);

  return task;
}