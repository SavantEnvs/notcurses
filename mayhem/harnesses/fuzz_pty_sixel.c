// Pixel graphics on a terminal that advertises sixel: the "terminal" answers
// notcurses' queries as a 256-color-register sixel terminal, then the fuzz
// input supplies an RGBA image, its geometry and blit options. ncvisual_blit
// with NCBLIT_PIXEL quantizes it (sixel.c octree color extraction and merge,
// band encoding), then the sprixel is moved, overdrawn, rendered and wiped.
#include "nc_pty.h"

// fuzz_pty_kitty.c reuses this harness with a kitty terminal's replies.
#ifndef NC_PIXEL_REPLIES
#define NC_PIXEL_REPLIES "\x1b[?62;4;22c\x1b[?2;0;256S\x1b[?1;0;256S\x1b[1;1R"
#endif

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  static const char replies[] = NC_PIXEL_REPLIES;
  fz_t f = { data, size };
  int rows = 1 + fz_u8(&f) % 64, cols = 1 + fz_u8(&f) % 64;
  uint8_t xf = fz_u8(&f);
  struct ncvisual_options vo = {
    .blitter = NCBLIT_PIXEL, .scaling = (ncscale_e)(fz_u8(&f) % 5),
    .y = fz_u8(&f) % 8, .x = fz_u8(&f) % 16,
    .flags = fz_u8(&f) & (NCVISUAL_OPTION_ADDALPHA | NCVISUAL_OPTION_BLEND | NCVISUAL_OPTION_NODEGRADE),
    .transcolor = fz_u32(&f),
  };
  size_t need = (size_t)rows * cols * 4;
  if(f.n < need) return 0; // not enough pixel data for the declared geometry
  nc_pty p;
  if(nc_pty_start(&p, replies, sizeof(replies) - 1)) return 0;
  if(p.nc){
    struct ncvisual* ncv = ncvisual_from_rgba(f.d, rows, cols * 4, cols);
    if(ncv){
      struct ncplane* std = notcurses_stdplane(p.nc);
      ncplane_options po = { .rows = 12, .cols = 40 };
      struct ncplane* host = ncplane_create(std, &po);
      if(host){
        vo.n = host;
        if(xf & 1) vo.flags |= NCVISUAL_OPTION_CHILDPLANE;
        struct ncplane* out = ncvisual_blit(p.nc, ncv, &vo);
        notcurses_render(p.nc);
        if(out && (xf & 2)){
          ncplane_move_yx(out, (xf >> 4) & 7, (xf >> 2) & 3);
          notcurses_render(p.nc);
        }
        if(xf & 4){ // a text plane on top of the bitmap, then erased
          ncplane_options to = { .rows = 2, .cols = 10, .y = 1, .x = 1 };
          struct ncplane* t = ncplane_create(std, &to);
          if(t){ ncplane_putstr(t, "overlay"); notcurses_render(p.nc); ncplane_erase(t); notcurses_render(p.nc); ncplane_destroy(t); }
        }
        if(out && out != host && (xf & 8)){
          ncplane_destroy(out);
          notcurses_render(p.nc);
        }
        ncplane_family_destroy(host);
        notcurses_render(p.nc);
      }
      ncvisual_destroy(ncv);
    }
  }
  nc_pty_finish(&p);
  return 0;
}
