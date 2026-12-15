// Plane geometry: an op interpreter over a small family of planes in a pile
// (create with unclamped dims/margins, resize, move, reparent, mergedown,
// gradient/stain/format, box, render). Reaches ncplane_new_internal and the
// cell-array sizing, resize, z-axis/pile code and fill.c.
#include "nc_fuzz_common.h"

#define MAXP 6

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  struct notcurses* nc = nc_fuzz_ctx();
  fz_t f = { data, size };
  struct ncplane* root = nc_fuzz_pile(nc, 1 + fz_u8(&f) % 40, 1 + fz_u8(&f) % 80, 0);
  if(!root) return 0;
  struct ncplane* pl[MAXP] = { root };
  int np = 1;
  int ops = 0;
  while(f.n && ops++ < 48){
    uint8_t op = fz_u8(&f) % 13;
    struct ncplane* a = pl[fz_u8(&f) % np];
    struct ncplane* b = pl[fz_u8(&f) % np];
    switch(op){
      case 0: if(np < MAXP){
        // dims are limited to 16 bits: a plane is rows*cols cells of 16 bytes,
        // so larger requests only measure the allocator
        ncplane_options o = {
          .y = (int16_t)fz_u16(&f), .x = (int16_t)fz_u16(&f),
          .rows = fz_u16(&f) % 512, .cols = fz_u16(&f) % 512,
          .flags = fz_u8(&f) & 0x3f, .margin_b = fz_u8(&f), .margin_r = fz_u8(&f),
        };
        // with *ALIGNED, x/y are an ncalign_e (notcurses.h, ncplane_options)
        if(o.flags & NCPLANE_OPTION_HORALIGNED) o.x = NCALIGN_LEFT + (uint16_t)o.x % 3;
        if(o.flags & NCPLANE_OPTION_VERALIGNED) o.y = NCALIGN_LEFT + (uint16_t)o.y % 3;
        struct ncplane* n = ncplane_create(a, &o);
        if(n) pl[np++] = n;
      } break;
      case 1: ncplane_resize(a, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f), fz_u8(&f), fz_u8(&f),
                             (int8_t)fz_u8(&f), (int8_t)fz_u8(&f), fz_u16(&f) % 512, fz_u16(&f) % 512); break;
      case 2: ncplane_move_yx(a, (int16_t)fz_u16(&f), (int16_t)fz_u16(&f)); break;
      case 3: if(a != root && b != a) ncplane_reparent(a, b); break;
      case 4: if(a != b) ncplane_mergedown(a, b, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f), fz_u8(&f), fz_u8(&f),
                                           (int8_t)fz_u8(&f), (int8_t)fz_u8(&f)); break;
      case 5: { char egc[5] = {0}; for(int i = 0 ; i < 4 ; ++i) egc[i] = (char)fz_u8(&f);
                ncplane_gradient(a, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f), fz_u8(&f), fz_u8(&f), egc,
                                 fz_u16(&f), fz_u64(&f), fz_u64(&f), fz_u64(&f), fz_u64(&f)); } break;
      case 6: ncplane_stain(a, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f), fz_u8(&f), fz_u8(&f),
                            fz_u64(&f), fz_u64(&f), fz_u64(&f), fz_u64(&f)); break;
      case 7: ncplane_format(a, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f), fz_u8(&f), fz_u8(&f), fz_u16(&f)); break;
      case 8: ncplane_gradient2x1(a, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f), fz_u8(&f), fz_u8(&f),
                                  fz_u32(&f), fz_u32(&f), fz_u32(&f), fz_u32(&f)); break;
      case 9: { nccell ul = NCCELL_TRIVIAL_INITIALIZER, ur = NCCELL_TRIVIAL_INITIALIZER, ll = NCCELL_TRIVIAL_INITIALIZER,
                lr = NCCELL_TRIVIAL_INITIALIZER, hl = NCCELL_TRIVIAL_INITIALIZER, vl = NCCELL_TRIVIAL_INITIALIZER;
                if(nccells_rounded_box(a, fz_u16(&f), fz_u64(&f), &ul, &ur, &ll, &lr, &hl, &vl) == 0){
                  ncplane_cursor_move_yx(a, (int8_t)fz_u8(&f), (int8_t)fz_u8(&f));
                  ncplane_box(a, &ul, &ur, &ll, &lr, &hl, &vl, fz_u8(&f), fz_u8(&f), fz_u16(&f));
                  nccell_release(a, &ul); nccell_release(a, &ur); nccell_release(a, &ll);
                  nccell_release(a, &lr); nccell_release(a, &hl); nccell_release(a, &vl);
                } } break;
      case 10: ncpile_render(root); break;
      case 11: if(fz_u8(&f) & 1) ncplane_move_top(a); else ncplane_move_bottom(a); break;
      case 12: ncplane_resize_simple(a, fz_u16(&f) % 512, fz_u16(&f) % 512); break;
    }
  }
  ncpile_render(root);
  // reparenting may have moved planes into other piles; destroy every plane we made
  for(int i = np - 1 ; i > 0 ; --i){
    if(ncplane_parent(pl[i]) == pl[i]){
      ncplane_family_destroy(pl[i]);
    }
  }
  ncplane_family_destroy(root);
  return 0;
}
