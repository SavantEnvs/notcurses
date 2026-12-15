// Sixel decoder: ncvisual_from_sixel() on an arbitrary sixel control string,
// then a cell blit of the decoded image and a render.
#include "nc_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  if(size < 2) return 0;
  struct notcurses* nc = nc_fuzz_ctx();
  unsigned leny = 1 + data[0] % 64, lenx = 1 + data[1] % 64;
  char* s = (char*)malloc(size - 2 + 1);
  memcpy(s, data + 2, size - 2);
  s[size - 2] = '\0';
  struct ncvisual* ncv = ncvisual_from_sixel(s, leny, lenx);
  free(s);
  if(!ncv) return 0;
  struct ncplane* p = nc_fuzz_pile(nc, 40, 80, 0);
  if(p){
    struct ncvisual_options vo = { .n = p, .blitter = NCBLIT_2x1, .scaling = NCSCALE_NONE };
    ncvisual_blit(nc, ncv, &vo);
    ncpile_render(p);
    ncplane_family_destroy(p);
  }
  ncvisual_destroy(ncv);
  return 0;
}
