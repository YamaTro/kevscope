#ifndef _QNX_SOURCE
#define _QNX_SOURCE
#endif

#include <errno.h>
#include <pthread.h>
#include <sched.h>
#include <semaphore.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/neutrino.h>
#include <time.h>

enum { IPC_COUNT = 300, LOW_PRIORITY = 10, HIGH_PRIORITY = 25 };

static int channel;
static pthread_mutex_t work_lock = PTHREAD_MUTEX_INITIALIZER;
static sem_t first_update_ready;
static sem_t contender_ready;
static int work_steps;

static int check_call(int result, const char *operation)
{
    if (result == -1) {
        perror(operation);
        exit(EXIT_FAILURE);
    }
    return result;
}

static void check_pthread(int error, const char *operation)
{
    if (error != 0) {
        errno = error;
        check_call(-1, operation);
    }
}

static pthread_t start_thread(void *(*run)(void *), const char *role, int priority)
{
    pthread_t thread;
    pthread_attr_t attr;
    struct sched_param param = { .sched_priority = priority };

    check_pthread(pthread_attr_init(&attr), "pthread_attr_init");
    check_pthread(pthread_attr_setinheritsched(&attr, PTHREAD_EXPLICIT_SCHED),
                  "pthread_attr_setinheritsched");
    check_pthread(pthread_attr_setschedpolicy(&attr, SCHED_FIFO),
                  "pthread_attr_setschedpolicy");
    check_pthread(pthread_attr_setschedparam(&attr, &param),
                  "pthread_attr_setschedparam");

    int error = pthread_create(&thread, &attr, run, (void *)role);
    check_pthread(pthread_attr_destroy(&attr), "pthread_attr_destroy");
    if (error == EPERM || error == ENOTSUP) {
        fprintf(stderr, "%s: SCHED_FIFO priority %d unavailable (%s); inheriting scheduling\n",
                role, priority, strerror(error));
        error = pthread_create(&thread, NULL, run, (void *)role);
    }
    check_pthread(error, "pthread_create");
    return thread;
}

static void name_thread(const char *role)
{
    pthread_t tid = pthread_self();
    if (pthread_setname_np(tid, role) != 0) {
        printf("tid=%d role=%s\n", (int)tid, role);
        fflush(stdout);
    }
}

static void busy_wait_ms(int milliseconds)
{
    struct timespec start, now;
    check_call(clock_gettime(CLOCK_MONOTONIC, &start), "clock_gettime");
    do {
        check_call(clock_gettime(CLOCK_MONOTONIC, &now), "clock_gettime");
    } while ((now.tv_sec - start.tv_sec) * 1000000000LL +
             (now.tv_nsec - start.tv_nsec) < milliseconds * 1000000LL);
}

static void *server(void *role)
{
    name_thread(role);
    for (;;) {
        char message[64] = {0};
        int rcvid = check_call(MsgReceive(channel, message, sizeof(message) - 1, NULL),
                               "MsgReceive");
        if (rcvid == 0) {
            continue;
        }
        if (strcmp(message, "quit") == 0) {
            check_call(MsgReply(rcvid, 0, "bye", sizeof("bye")), "MsgReply quit");
            return NULL;
        }
        check_call(MsgReply(rcvid, 0, "ok", sizeof("ok")), "MsgReply ping");
    }
}

static void *client(void *role)
{
    name_thread(role);
    int coid = check_call(ConnectAttach(0, 0, channel, _NTO_SIDE_CHANNEL, 0),
                          "ConnectAttach");
    char reply[4];
    for (int i = 0; i < IPC_COUNT; ++i) {
        check_call(MsgSend(coid, "ping", sizeof("ping"), reply, sizeof(reply)),
                   "MsgSend ping");
    }
    check_call(MsgSend(coid, "quit", sizeof("quit"), reply, sizeof(reply)), "MsgSend quit");
    check_call(ConnectDetach(coid), "ConnectDetach");
    return NULL;
}

static void *mutex_worker(void *role)
{
    name_thread(role);
    check_pthread(pthread_mutex_lock(&work_lock), "pthread_mutex_lock");
    ++work_steps;
    check_pthread(pthread_mutex_unlock(&work_lock), "pthread_mutex_unlock");

    check_call(sem_post(&first_update_ready), "sem_post first_update_ready");
    check_call(sem_wait(&contender_ready), "sem_wait contender_ready");
    busy_wait_ms(300);

    check_pthread(pthread_mutex_lock(&work_lock), "pthread_mutex_lock");
    ++work_steps;
    check_pthread(pthread_mutex_unlock(&work_lock), "pthread_mutex_unlock");
    return NULL;
}

static void *mutex_contender(void *role)
{
    name_thread(role);
    check_call(sem_wait(&first_update_ready), "sem_wait first_update_ready");
    check_call(sem_post(&contender_ready), "sem_post contender_ready");
    check_pthread(pthread_mutex_lock(&work_lock), "pthread_mutex_lock");
    ++work_steps;
    check_pthread(pthread_mutex_unlock(&work_lock), "pthread_mutex_unlock");
    return NULL;
}

static void *blocking_waiter(void *role)
{
    name_thread(role);
    const uint64_t wait_ns = 20000000; /* One wake after 20 ms. */
    check_call(TimerTimeout(CLOCK_MONOTONIC, _NTO_TIMEOUT_NANOSLEEP, NULL, &wait_ns, NULL),
               "TimerTimeout");
    return NULL;
}

int main(void)
{
    /* Keep the server's configured priority when the client sends. */
    channel = check_call(ChannelCreate(_NTO_CHF_PRIVATE | _NTO_CHF_FIXED_PRIORITY),
                         "ChannelCreate");
    check_call(sem_init(&first_update_ready, 0, 0), "sem_init first_update_ready");
    check_call(sem_init(&contender_ready, 0, 0), "sem_init contender_ready");

    pthread_t server_thread = start_thread(server, "srv_fast", HIGH_PRIORITY);
    pthread_t client_thread = start_thread(client, "cli_high", HIGH_PRIORITY);
    pthread_t contender_thread = start_thread(mutex_contender, "mutex_high", HIGH_PRIORITY);
    pthread_t worker_thread = start_thread(mutex_worker, "worker_low", LOW_PRIORITY);
    pthread_t waiter_thread = start_thread(blocking_waiter, "waiter", LOW_PRIORITY);

    check_pthread(pthread_join(client_thread, NULL), "pthread_join cli_high");
    check_pthread(pthread_join(server_thread, NULL), "pthread_join srv_fast");
    check_pthread(pthread_join(contender_thread, NULL), "pthread_join mutex_high");
    check_pthread(pthread_join(worker_thread, NULL), "pthread_join worker_low");
    check_pthread(pthread_join(waiter_thread, NULL), "pthread_join waiter");

    check_call(ChannelDestroy(channel), "ChannelDestroy");
    check_call(sem_destroy(&first_update_ready), "sem_destroy first_update_ready");
    check_call(sem_destroy(&contender_ready), "sem_destroy contender_ready");
    check_pthread(pthread_mutex_destroy(&work_lock), "pthread_mutex_destroy");
    if (work_steps != 3) {
        fputs("mutex workload did not complete\n", stderr);
        return EXIT_FAILURE;
    }

    printf("DEMO_FIXED_DONE: ipc=%d\n", IPC_COUNT);
    return 0;
}
