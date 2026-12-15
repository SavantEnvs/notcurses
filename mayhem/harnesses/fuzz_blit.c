// Pixel blitting: build an ncvisual from fuzz pixels with one of the
// constructors, optionally resize/rotate it, blit it with a cell blitter onto
// a plane, render, and convert the plane back to RGBA.
#include "nc_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  struct notcurses* nc = nc_fuzz_ctx();
  fz_t f = { data, size };
  uint8_t ctor = fz_u8(&f) % 5;
  int rows = 1 + fz_u8(&f) % 48, cols = 1 + fz_u8(&f) % 48;
  int pad = fz_u8(&f) % 4;
  ncblitter_e blitter = (ncblitter_e)(fz_u8(&f) % 9); // DEFAULT..PIXEL
  ncscale_e scale = (ncscale_e)(fz_u8(&f) % 5);
  uint8_t xf = fz_u8(&f);
  struct ncvisual_options vo = {
    .scaling = scale, .blitter = blitter,
    .y = (int8_t)fz_u8(&f), .x = (int8_t)fz_u8(&f),
    .begy = fz_u8(&f) % 64, .begx = fz_u8(&f) % 64,
    .leny = fz_u8(&f) % 64, .lenx = fz_u8(&f) % 64,
    .flags = fz_u8(&f) & 0x3f, .transcolor = fz_u32(&f),
  };
  // with *ALIGNED, x/y are an ncalign_e (notcurses.h, ncvisual_options)
  if(vo.flags & NCVISUAL_OPTION_HORALIGNED) vo.x = NCALIGN_LEFT + (uint8_t)vo.x % 3;
  if(vo.flags & NCVISUAL_OPTION_VERALIGNED) vo.y = NCALIGN_LEFT + (uint8_t)vo.y % 3;
  int bpp = (ctor == 1) ? 3 : (ctor == 4 ? 1 : 4);
  int stride = (cols + pad) * bpp;
  size_t need = (size_t)rows * stride;
  uint32_t palette[256];
  if(ctor == 4){ // palette bytes only for the palette-indexed constructor
    for(int i = 0 ; i < 256 ; ++i) palette[i] = fz_u32(&f);
  }
  if(f.n < need) return 0; // not enough pixel data for the declared geometry
  struct ncvisual* ncv = NULL;
  switch(ctor){
    case 0: ncv = ncvisual_from_rgba(f.d, rows, stride, cols); break;
    case 1: ncv = ncvisual_from_rgb_packed(f.d, rows, stride, cols, xf); break;
    case 2: ncv = ncvisual_from_rgb_loose(f.d, rows, stride, cols, xf); break;
    case 3: ncv = ncvisual_from_bgra(f.d, rows, stride, cols); break;
    case 4: ncv = ncvisual_from_palidx(f.d, rows, stride, cols, 256, 1, palette); break;
  }
  if(!ncv) return 0;
  if(xf & 0x40) ncvisual_resize(ncv, 1 + (xf & 0x1f), 1 + ((xf >> 1) & 0x1f));
  if(xf & 0x80) ncvisual_rotate(ncv, (xf & 0x3) * 1.5707963267948966);
  if(xf & 0x20) ncvisual_resize_noninterpolative(ncv, 1 + (xf & 0xf), 1 + (xf & 0x1f));
  struct ncplane* p = nc_fuzz_pile(nc, 30, 60, 0);
  if(p){
    if(xf & 0x10){
      vo.flags |= NCVISUAL_OPTION_CHILDPLANE;
    }
    vo.n = p;
    ncvisual_blit(nc, ncv, &vo);
    ncpile_render(p);
    unsigned py, px;
    uint32_t* rgba = ncplane_as_rgba(p, blitter, 0, 0, 0, 0, &py, &px);
    free(rgba);
    ncplane_family_destroy(p);
  }
  ncvisual_destroy(ncv);
  return 0;
}
