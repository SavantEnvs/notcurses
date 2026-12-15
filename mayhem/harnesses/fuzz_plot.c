// Plots and progress bars: ncuplot/ncdplot with fuzz options (gridtype,
// domain, flags, bounds) fed a stream of samples, and an ncprogbar set to
// fuzz progress values, rendered as they change. Reaches plot.c and progbar.c.
#include "nc_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  struct notcurses* nc = nc_fuzz_ctx();
  fz_t f = { data, size };
  struct ncplane* root = nc_fuzz_pile(nc, 30, 80, 0);
  if(!root) return 0;
  char* title = fz_str(&f, 32);
  ncplot_options po = {
    .maxchannels = fz_u64(&f), .minchannels = fz_u64(&f),
    .legendstyle = fz_u16(&f),
    .gridtype = (ncblitter_e)(fz_u8(&f) % 9),
    .rangex = (int)(fz_u16(&f) % 300) - 10,
    .title = (fz_u8(&f) & 1) ? title : NULL,
    .flags = fz_u8(&f) & 0x1f,
  };
  uint8_t kind = fz_u8(&f);
  ncplane_options pp = { .rows = 1 + fz_u8(&f) % 20, .cols = 1 + fz_u8(&f) % 70 };
  struct ncplane* pl = ncplane_create(root, &pp);
  struct ncuplot* up = NULL;
  struct ncdplot* dp = NULL;
  if(pl){
    if(kind & 1){
      uint64_t miny = fz_u64(&f) % 1000, maxy = fz_u64(&f) % 100000;
      up = ncuplot_create(pl, &po, miny, maxy); // takes ownership of pl
    }else{
      double miny = (int16_t)fz_u16(&f), maxy = (int16_t)fz_u16(&f);
      dp = ncdplot_create(pl, &po, miny, maxy);
    }
  }
  ncplane_options bp = { .rows = 1 + fz_u8(&f) % 6, .cols = 1 + fz_u8(&f) % 40, .y = 22 };
  struct ncplane* bpl = ncplane_create(root, &bp);
  ncprogbar_options bo = { .ulchannel = fz_u32(&f), .urchannel = fz_u32(&f),
                           .blchannel = fz_u32(&f), .brchannel = fz_u32(&f), .flags = fz_u8(&f) & 1 };
  struct ncprogbar* bar = bpl ? ncprogbar_create(bpl, &bo) : NULL;
  int n = 0;
  while(f.n && n++ < 200){
    uint8_t op = fz_u8(&f);
    uint64_t x = fz_u16(&f);
    uint32_t y = fz_u32(&f);
    if(up){
      if(op & 1) ncuplot_set_sample(up, x, y); else ncuplot_add_sample(up, x, y);
    }
    if(dp){
      double dy = (int32_t)y / 16.0;
      if(op & 1) ncdplot_set_sample(dp, x, dy); else ncdplot_add_sample(dp, x, dy);
    }
    if(bar && (op & 2)) ncprogbar_set_progress(bar, (y % 1200) / 1000.0 - 0.1);
    if((op & 0xf0) == 0xf0) ncpile_render(root);
  }
  ncpile_render(root);
  if(up) ncuplot_destroy(up);
  if(dp) ncdplot_destroy(dp);
  if(bar) ncprogbar_destroy(bar);
  ncplane_family_destroy(root);
  free(title);
  return 0;
}
