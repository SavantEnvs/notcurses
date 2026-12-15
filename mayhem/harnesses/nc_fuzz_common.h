// Shared helpers for the notcurses fuzz harnesses (mayhem/ layer, not upstream).
#ifndef NC_FUZZ_COMMON_H
#define NC_FUZZ_COMMON_H
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <notcurses/notcurses.h>

// Byte consumer over the fuzz input.
typedef struct { const uint8_t* d; size_t n; } fz_t;
static inline uint8_t fz_u8(fz_t* f){ if(!f->n) return 0; uint8_t v = *f->d++; f->n--; return v; }
static inline uint16_t fz_u16(fz_t* f){ uint16_t a = fz_u8(f); return (uint16_t)(a | (fz_u8(f) << 8)); }
static inline uint32_t fz_u32(fz_t* f){ uint32_t a = fz_u16(f); return a | ((uint32_t)fz_u16(f) << 16); }
static inline uint64_t fz_u64(fz_t* f){ uint64_t a = fz_u32(f); return a | ((uint64_t)fz_u32(f) << 32); }
// Take up to 'max' bytes as a fresh NUL-terminated string (caller frees).
static inline char* fz_str(fz_t* f, size_t max){
  size_t len = fz_u8(f);
  if(len > max) len = max;
  if(len > f->n) len = f->n;
  char* s = (char*)malloc(len + 1);
  memcpy(s, f->d, len); s[len] = '\0';
  f->d += len; f->n -= len;
  return s;
}

// One headless notcurses context per process, created on first use and kept for
// the whole run: notcurses allows a single context per process, and its init
// costs a terminfo load plus an input thread. Each input works on its own pile
// (ncpile_create) that it destroys before returning, so nothing an input
// creates survives into the next; the standard plane is never written.
static struct notcurses* nc_fuzz_ctx(void){
  static struct notcurses* nc;
  if(nc){
    return nc;
  }
  setenv("TERM", "xterm-256color", 0);
  FILE* out = fopen("/dev/null", "w");
  notcurses_options opts = {
    .loglevel = NCLOGLEVEL_SILENT,
    .flags = NCOPTION_SUPPRESS_BANNERS | NCOPTION_NO_ALTERNATE_SCREEN |
             NCOPTION_INHIBIT_SETLOCALE | NCOPTION_NO_QUIT_SIGHANDLERS |
             NCOPTION_NO_WINCH_SIGHANDLER | NCOPTION_NO_CLEAR_BITMAPS |
             NCOPTION_DRAIN_INPUT,
  };
  nc = notcurses_core_init(&opts, out);
  if(!nc){
    fprintf(stderr, "notcurses_core_init failed\n");
    abort();
  }
  return nc;
}

static inline struct ncplane* nc_fuzz_pile(struct notcurses* nc, unsigned rows, unsigned cols, uint64_t flags){
  ncplane_options o = { .rows = rows, .cols = cols, .flags = flags };
  return ncpile_create(nc, &o);
}
#endif
