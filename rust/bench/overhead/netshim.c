/* An LD_PRELOAD shim that counts every byte and packet a process puts on its sockets, for
 * the P2P overhead measurement (docs/how-it-works/p2p-overhead.md). Linux + glibc.
 *
 *   cc -O2 -shared -fPIC -o netshim.so netshim.c -ldl -lpthread
 *   NETSHIM_LOG=conns.jsonl LD_PRELOAD=./netshim.so <program>
 *
 * Why beside the engine's own counters: those see EL and CL payload, but not the embedded
 * Swarm node (vendored, its socket is out of reach), not QUIC below its streams, and no
 * packet headers. This sees each socket, whoever opened it.
 *
 * A socket belongs to Swarm when the thread that made it is one of the Swarm node's own
 * runtime (rust/swarm names them "myotis-swarm"); every other one is Ethereum's (EL or CL).
 * One JSON line per socket is written when it closes, and for all open ones when the program
 * calls netshim_dump(). TCP lines carry the kernel's own segment counts (TCP_INFO), so that
 * header bytes can be added; UDP lines count datagrams, GSO/GRO batches split.
 */
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <dlfcn.h>
#include <errno.h>
#include <netinet/in.h>
#include <linux/tcp.h>
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

#ifndef UDP_SEGMENT
#define UDP_SEGMENT 103
#endif
#ifndef UDP_GRO
#define UDP_GRO 104
#endif
#ifndef SOL_UDP
#define SOL_UDP 17
#endif

#define MAXFD 65536
enum { ETH = 0, SWARM = 1 };

typedef struct {
  _Atomic int used; /* 0 no, 1 tcp, 2 udp */
  int owner;
  int inbound;
  int64_t opened_ms;
  _Atomic int64_t first_rx_ms;
  struct sockaddr_storage peer;
  _Atomic uint64_t rx, tx, prx, ptx;
} sock_t;

static sock_t socks[MAXFD];
/* rx, tx, packets rx, packets tx: [owner][tcp|udp]. TCP packets come from TCP_INFO instead. */
static _Atomic uint64_t totals[2][2][4];
static _Atomic uint64_t opened[2][2];
static FILE *logf_;
static pthread_mutex_t loglock = PTHREAD_MUTEX_INITIALIZER;

#define REAL(ret, name, ...)                                  \
  static ret (*real)(__VA_ARGS__);                            \
  if (!real) real = (ret(*)(__VA_ARGS__))dlsym(RTLD_NEXT, name)

static int64_t now_ms(void) {
  struct timespec t;
  clock_gettime(CLOCK_REALTIME, &t);
  return (int64_t)t.tv_sec * 1000 + t.tv_nsec / 1000000;
}

__attribute__((constructor)) static void init(void) {
  const char *p = getenv("NETSHIM_LOG");
  if (p) logf_ = fopen(p, "ae");
}

static sock_t *get(int fd) {
  if (fd < 0 || fd >= MAXFD) return NULL;
  sock_t *s = &socks[fd];
  return atomic_load_explicit(&s->used, memory_order_acquire) ? s : NULL;
}

static void track(int fd, int kind, int inbound) {
  if (fd < 0 || fd >= MAXFD) return;
  sock_t *s = &socks[fd];
  char name[17] = {0};
  prctl(PR_GET_NAME, name);
  s->owner = strncmp(name, "myotis-swarm", 12) == 0 ? SWARM : ETH;
  s->inbound = inbound;
  s->opened_ms = now_ms();
  s->first_rx_ms = 0;
  memset(&s->peer, 0, sizeof s->peer);
  s->rx = s->tx = s->prx = s->ptx = 0;
  opened[s->owner][kind - 1]++;
  atomic_store_explicit(&s->used, kind, memory_order_release);
}

static void add(int fd, int tx, ssize_t n, uint64_t packets) {
  int e = errno;
  sock_t *s = get(fd);
  if (s && n > 0) {
    int k = s->used - 1;
    if (k >= 0) {
      if (tx) {
        s->tx += (uint64_t)n;
        s->ptx += packets;
      } else {
        s->rx += (uint64_t)n;
        s->prx += packets;
        if (!s->first_rx_ms) s->first_rx_ms = now_ms();
      }
      totals[s->owner][k][tx ? 1 : 0] += (uint64_t)n;
      totals[s->owner][k][tx ? 3 : 2] += packets;
    }
  }
  errno = e;
}

static void addr_text(const struct sockaddr_storage *a, char *out, size_t cap) {
  char ip[INET6_ADDRSTRLEN] = "";
  if (a->ss_family == AF_INET) {
    const struct sockaddr_in *v4 = (const void *)a;
    inet_ntop(AF_INET, &v4->sin_addr, ip, sizeof ip);
    snprintf(out, cap, "%s:%u", ip, ntohs(v4->sin_port));
  } else if (a->ss_family == AF_INET6) {
    const struct sockaddr_in6 *v6 = (const void *)a;
    inet_ntop(AF_INET6, &v6->sin6_addr, ip, sizeof ip);
    const char *t = strncmp(ip, "::ffff:", 7) == 0 ? ip + 7 : ip;
    snprintf(out, cap, strchr(t, ':') ? "[%s]:%u" : "%s:%u", t, ntohs(v6->sin6_port));
  } else {
    out[0] = 0;
  }
}

static void report(int fd, sock_t *s, int closing) {
  if (!logf_) return;
  char peer[80], local[80] = "";
  addr_text(&s->peer, peer, sizeof peer);
  struct sockaddr_storage l;
  socklen_t ln = sizeof l;
  memset(&l, 0, sizeof l);
  if (getsockname(fd, (struct sockaddr *)&l, &ln) == 0) addr_text(&l, local, sizeof local);
  /* Only the port: the line goes into a report. */
  const char *lport = strrchr(local, ':');
  uint64_t segin = s->prx, segout = s->ptx;
  uint32_t retrans = 0, rtt = 0, synack = 0;
  if (s->used == 1) {
    struct tcp_info ti;
    socklen_t n = sizeof ti;
    memset(&ti, 0, sizeof ti);
    if (getsockopt(fd, IPPROTO_TCP, TCP_INFO, &ti, &n) == 0) {
      segin = ti.tcpi_segs_in;
      segout = ti.tcpi_segs_out;
      retrans = ti.tcpi_total_retrans;
      rtt = ti.tcpi_rtt;
      synack = ti.tcpi_state != 2 /* SYN_SENT */ && ti.tcpi_rcv_mss > 0 && ti.tcpi_segs_in > 1;
    }
  }
  pthread_mutex_lock(&loglock);
  if (logf_) fprintf(logf_,
          "{\"t\":%lld,\"e\":\"%s\",\"fd\":%d,\"owner\":\"%s\",\"kind\":\"%s\",\"inbound\":%s,"
          "\"peer\":\"%s\",\"lport\":%s,\"opened\":%lld,\"firstRx\":%lld,\"rx\":%llu,\"tx\":%llu,"
          "\"segIn\":%llu,\"segOut\":%llu,\"retrans\":%u,\"rttUs\":%u,\"up\":%s}\n",
          (long long)now_ms(), closing ? "close" : "open", fd, s->owner ? "swarm" : "eth",
          s->used == 1 ? "tcp" : "udp", s->inbound ? "true" : "false", peer,
          lport ? lport + 1 : "0", (long long)s->opened_ms, (long long)s->first_rx_ms,
          (unsigned long long)s->rx, (unsigned long long)s->tx, (unsigned long long)segin,
          (unsigned long long)segout, retrans, rtt, synack || s->rx > 0 ? "true" : "false");
  pthread_mutex_unlock(&loglock);
}

/* For the measuring program (dlsym): 16 totals, [owner][tcp|udp][rx, tx, packets rx, tx],
 * then the 4 socket counts [owner][tcp|udp]. */
void netshim_totals(uint64_t out[20]) {
  int i = 0;
  for (int o = 0; o < 2; o++)
    for (int k = 0; k < 2; k++)
      for (int f = 0; f < 4; f++) out[i++] = totals[o][k][f];
  for (int o = 0; o < 2; o++)
    for (int k = 0; k < 2; k++) out[i++] = opened[o][k];
}

/* Writes a line for every open socket, and no line after that: call once, before the program
 * closes them, so that each socket has one line. */
void netshim_dump(void) {
  for (int fd = 0; fd < MAXFD; fd++) {
    sock_t *s = get(fd);
    if (s) report(fd, s, 0);
  }
  pthread_mutex_lock(&loglock);
  if (logf_) fclose(logf_);
  logf_ = NULL;
  pthread_mutex_unlock(&loglock);
}

int socket(int domain, int type, int protocol) {
  REAL(int, "socket", int, int, int);
  int fd = real(domain, type, protocol);
  int e = errno, t = type & 0xf;
  if (fd >= 0 && (domain == AF_INET || domain == AF_INET6) && (t == SOCK_STREAM || t == SOCK_DGRAM))
    track(fd, t == SOCK_STREAM ? 1 : 2, 0);
  errno = e;
  return fd;
}

int connect(int fd, const struct sockaddr *a, socklen_t n) {
  REAL(int, "connect", int, const struct sockaddr *, socklen_t);
  sock_t *s = get(fd);
  if (s && a && n <= sizeof s->peer) memcpy(&s->peer, a, n);
  return real(fd, a, n);
}

int accept4(int fd, struct sockaddr *a, socklen_t *n, int flags) {
  REAL(int, "accept4", int, struct sockaddr *, socklen_t *, int);
  int c = real(fd, a, n, flags);
  int e = errno;
  if (c >= 0 && get(fd)) {
    track(c, 1, 1);
    if (a && n && *n <= sizeof socks[0].peer && c < MAXFD) memcpy(&socks[c].peer, a, *n);
  }
  errno = e;
  return c;
}

int close(int fd) {
  REAL(int, "close", int);
  sock_t *s = get(fd);
  if (s) {
    int e = errno;
    report(fd, s, 1);
    atomic_store_explicit(&s->used, 0, memory_order_release);
    errno = e;
  }
  return real(fd);
}

/* A batch (GSO on send, GRO on receive) is several datagrams of `seg` bytes. */
static uint64_t batch(const struct msghdr *m, ssize_t n) {
  if (n <= 0) return 0;
  for (struct cmsghdr *c = CMSG_FIRSTHDR(m); c; c = CMSG_NXTHDR((struct msghdr *)m, c)) {
    if (c->cmsg_level == SOL_UDP && (c->cmsg_type == UDP_SEGMENT || c->cmsg_type == UDP_GRO)) {
      uint16_t seg;
      memcpy(&seg, CMSG_DATA(c), sizeof seg);
      if (seg) return ((uint64_t)n + seg - 1) / seg;
    }
  }
  return 1;
}

ssize_t send(int fd, const void *b, size_t n, int f) {
  REAL(ssize_t, "send", int, const void *, size_t, int);
  ssize_t r = real(fd, b, n, f);
  add(fd, 1, r, 1);
  return r;
}
ssize_t sendto(int fd, const void *b, size_t n, int f, const struct sockaddr *a, socklen_t l) {
  REAL(ssize_t, "sendto", int, const void *, size_t, int, const struct sockaddr *, socklen_t);
  ssize_t r = real(fd, b, n, f, a, l);
  add(fd, 1, r, 1);
  return r;
}
ssize_t sendmsg(int fd, const struct msghdr *m, int f) {
  REAL(ssize_t, "sendmsg", int, const struct msghdr *, int);
  ssize_t r = real(fd, m, f);
  if (r > 0) add(fd, 1, r, batch(m, r));
  return r;
}
int sendmmsg(int fd, struct mmsghdr *v, unsigned n, int f) {
  REAL(int, "sendmmsg", int, struct mmsghdr *, unsigned, int);
  int r = real(fd, v, n, f);
  for (int i = 0; i < r; i++) add(fd, 1, v[i].msg_len, batch(&v[i].msg_hdr, v[i].msg_len));
  return r;
}
ssize_t write(int fd, const void *b, size_t n) {
  REAL(ssize_t, "write", int, const void *, size_t);
  ssize_t r = real(fd, b, n);
  if (get(fd)) add(fd, 1, r, 1);
  return r;
}
ssize_t writev(int fd, const struct iovec *v, int n) {
  REAL(ssize_t, "writev", int, const struct iovec *, int);
  ssize_t r = real(fd, v, n);
  if (get(fd)) add(fd, 1, r, 1);
  return r;
}
ssize_t recv(int fd, void *b, size_t n, int f) {
  REAL(ssize_t, "recv", int, void *, size_t, int);
  ssize_t r = real(fd, b, n, f);
  if (!(f & MSG_PEEK)) add(fd, 0, r, 1);
  return r;
}
ssize_t recvfrom(int fd, void *b, size_t n, int f, struct sockaddr *a, socklen_t *l) {
  REAL(ssize_t, "recvfrom", int, void *, size_t, int, struct sockaddr *, socklen_t *);
  ssize_t r = real(fd, b, n, f, a, l);
  if (!(f & MSG_PEEK)) add(fd, 0, r, 1);
  return r;
}
ssize_t recvmsg(int fd, struct msghdr *m, int f) {
  REAL(ssize_t, "recvmsg", int, struct msghdr *, int);
  ssize_t r = real(fd, m, f);
  if (r > 0 && !(f & MSG_PEEK)) add(fd, 0, r, batch(m, r));
  return r;
}
int recvmmsg(int fd, struct mmsghdr *v, unsigned n, int f, struct timespec *t) {
  REAL(int, "recvmmsg", int, struct mmsghdr *, unsigned, int, struct timespec *);
  int r = real(fd, v, n, f, t);
  if (!(f & MSG_PEEK))
    for (int i = 0; i < r; i++) add(fd, 0, v[i].msg_len, batch(&v[i].msg_hdr, v[i].msg_len));
  return r;
}
ssize_t read(int fd, void *b, size_t n) {
  REAL(ssize_t, "read", int, void *, size_t);
  ssize_t r = real(fd, b, n);
  if (get(fd)) add(fd, 0, r, 1);
  return r;
}
ssize_t readv(int fd, const struct iovec *v, int n) {
  REAL(ssize_t, "readv", int, const struct iovec *, int);
  ssize_t r = real(fd, v, n);
  if (get(fd)) add(fd, 0, r, 1);
  return r;
}
