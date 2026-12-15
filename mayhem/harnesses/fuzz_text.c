// Text output: arbitrary UTF-8 through ncplane_putstr/puttext/putegc on a
// scrolling/autogrowing plane, styles and channels, render, read back.
// Reaches notcurses.c EGC/wide-char handling, egcpool.h, layout.c, render.c.
#include "nc_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  struct notcurses* nc = nc_fuzz_ctx();
  fz_t f = { data, size };
  uint8_t hdr = fz_u8(&f);
  unsigned rows = 1 + fz_u8(&f) % 32, cols = 1 + fz_u8(&f) % 64;
  uint64_t pflags = 0;
  if(hdr & 1) pflags |= NCPLANE_OPTION_VSCROLL;
  if(hdr & 2) pflags |= NCPLANE_OPTION_AUTOGROW;
  struct ncplane* p = nc_fuzz_pile(nc, rows, cols, pflags);
  if(!p) return 0;
  int ops = 0;
  while(f.n && ops++ < 64){
    uint8_t op = fz_u8(&f) % 12;
    int y = (int8_t)fz_u8(&f), x = (int8_t)fz_u8(&f);
    switch(op){
      case 0: { char* s = fz_str(&f, 255); ncplane_putstr_yx(p, y, x, s); free(s); break; }
      case 1: { char* s = fz_str(&f, 255); ncplane_puttext(p, y, (ncalign_e)(x & 3), s, NULL); free(s); break; }
      case 2: { char* s = fz_str(&f, 16); size_t sbytes; ncplane_putegc_yx(p, y, x, s, &sbytes); free(s); break; }
      case 3: { char* s = fz_str(&f, 255); ncplane_putnstr_aligned(p, y, (ncalign_e)(x & 3), (size_t)fz_u8(&f), s); free(s); break; }
      case 4: ncplane_set_styles(p, fz_u16(&f)); ncplane_set_fg_rgb(p, fz_u32(&f)); ncplane_set_bg_rgb(p, fz_u32(&f)); break;
      case 5: ncplane_erase(p); break;
      case 6: ncplane_erase_region(p, y, x, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f)); break;
      case 7: ncplane_cursor_move_yx(p, y, x); { char* s = fz_str(&f, 255); ncplane_putstr(p, s); free(s); } break;
      case 8: ncplane_set_scrolling(p, fz_u8(&f) & 1); ncplane_scrollup(p, fz_u8(&f) % 8); break;
      case 9: { char* s = ncplane_contents(p, y, x, fz_u8(&f), fz_u8(&f)); free(s); break; }
      case 10: ncpile_render(p); break;
      // Not ncpile_render_to_file: upstream frees the pile's crender there
      // without clearing it (render.c:1476), so every later render or the pile
      // teardown is a use-after-free and the op would end ~1 in 12 inputs.
      case 11: { uint16_t sm; uint64_t ch; char* egc = ncplane_at_yx(p, y, x, &sm, &ch); free(egc); break; }
    }
  }
  ncpile_render(p);
  char* all = ncplane_contents(p, 0, 0, 0, 0);
  free(all);
  ncplane_family_destroy(p);
  return 0;
}
