// Test-only consumer stand-in: no network or NFQUEUE access.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
static volatile sig_atomic_t stopped = 0;
static void stop(int unused) { (void)unused; stopped = 1; }
int main(int argc, char **argv) {
  const char *pidfile = NULL, *log = NULL;
  int daemon = 0, fail = 0;
  for (int i = 1; i < argc; i++) {
    if (!strcmp(argv[i], "--daemon")) daemon = 1;
    else if (!strncmp(argv[i], "--pidfile=", 10)) pidfile = argv[i] + 10;
    else if (!strncmp(argv[i], "--debug=@", 9)) log = argv[i] + 9;
    else if (!strcmp(argv[i], "--fail-debug")) fail = 1;
  }
  if (log && fail) return 2;
  if (daemon) { pid_t child = fork(); if (child < 0) return 3; if (child > 0) return 0; setsid(); }
  signal(SIGTERM, stop);
  if (pidfile) { FILE *p = fopen(pidfile, "w"); if (!p) return 4; fprintf(p, "%d\n", getpid()); fclose(p); }
  int id = 0;
  while (!stopped) {
    if (log) { FILE *f = fopen(log, "a"); if (f) {
      id++;
      fprintf(f, "packet: id=%d len=100 mark=00000000 ifin=br0(2) ifout=ppp0(3)\nIP4: 192.168.1.2 => 203.0.113.10 proto=tcp ttl=64 sport=50000 dport=443\nTCP: len=1 : PRIVATE_PAYLOAD\nhostname: youtube.com\ndesync profile 6 (tls) matches\n* lua 'multisplit_6_1' : desync\npacket: id=%d drop\n", id, id);
      fclose(f);
    } }
    usleep(100000);
  }
  return 0;
}
