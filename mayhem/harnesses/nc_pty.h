// A fake terminal for the pty harnesses: notcurses runs on the slave side of
// a pseudoterminal; the harness plays the terminal on the master side, writing
// the bytes a terminal would send (query replies, keys) before init and
// draining everything notcurses writes.
#ifndef NC_PTY_H
#define NC_PTY_H
#include <fcntl.h>
#include <pthread.h>
#include <pty.h>
#include <termios.h>
#include <unistd.h>
#include "nc_fuzz_common.h"

// The terminal's replies are written before init, in one go, so they must fit
// the pty's input buffer (4 KiB on Linux); the harness rejects longer inputs.
#define NC_PTY_MAX_INPUT 3072

typedef struct {
  int master, slave, saved_stdin;
  FILE* out;
  pthread_t drain;
  struct notcurses* nc;
} nc_pty;

static void* nc_pty_drain(void* arg){
  int fd = *(int*)arg;
  char buf[8192];
  while(read(fd, buf, sizeof(buf)) > 0){
    ;
  }
  return NULL;
}

static int nc_pty_write(int fd, const void* d, size_t n){
  size_t off = 0;
  while(off < n){
    ssize_t w = write(fd, (const char*)d + off, n - off);
    if(w <= 0) return -1;
    off += (size_t)w;
  }
  return 0;
}

// Open the pty, queue 'reply' as terminal output, start notcurses on it.
static int nc_pty_start(nc_pty* p, const void* reply, size_t len){
  memset(p, 0, sizeof(*p));
  setenv("TERM", "xterm-256color", 0);
  struct winsize ws = { .ws_row = 24, .ws_col = 80, .ws_xpixel = 640, .ws_ypixel = 240 };
  if(openpty(&p->master, &p->slave, NULL, NULL, &ws)) return -1;
  struct termios t;
  if(tcgetattr(p->slave, &t) == 0){
    cfmakeraw(&t);
    tcsetattr(p->slave, TCSANOW, &t);
  }
  if(nc_pty_write(p->master, reply, len)){
    close(p->master); close(p->slave);
    return -1;
  }
  pthread_create(&p->drain, NULL, nc_pty_drain, &p->master);
  p->saved_stdin = dup(STDIN_FILENO);
  dup2(p->slave, STDIN_FILENO);
  p->out = fdopen(dup(p->slave), "w");
  notcurses_options opts = {
    .loglevel = NCLOGLEVEL_SILENT,
    .flags = NCOPTION_SUPPRESS_BANNERS | NCOPTION_NO_ALTERNATE_SCREEN |
             NCOPTION_INHIBIT_SETLOCALE | NCOPTION_NO_QUIT_SIGHANDLERS |
             NCOPTION_NO_WINCH_SIGHANDLER,
  };
  p->nc = notcurses_core_init(&opts, p->out);
  return 0;
}

static void nc_pty_finish(nc_pty* p){
  if(p->nc) notcurses_stop(p->nc);
  fclose(p->out);
  dup2(p->saved_stdin, STDIN_FILENO);
  close(p->saved_stdin);
  close(p->slave); // with no slave fd left, the drain thread's read() fails
  pthread_join(p->drain, NULL);
  close(p->master);
}
#endif
