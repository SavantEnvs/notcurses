// ncreader text editing: decode the input into a stream of ncinput events
// (codepoints, NCKEY_* keys, modifiers, mouse coordinates) and offer them to an
// ncreader, reading back its contents.
#include "nc_fuzz_common.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  struct notcurses* nc = nc_fuzz_ctx();
  fz_t f = { data, size };
  struct ncplane* root = nc_fuzz_pile(nc, 24, 80, 0);
  if(!root) return 0;
  ncplane_options po = { .rows = 1 + fz_u8(&f) % 8, .cols = 1 + fz_u8(&f) % 40 };
  struct ncplane* rp = ncplane_create(root, &po);
  ncreader_options ro = { .flags = fz_u8(&f) & 0xf, .tchannels = fz_u64(&f) };
  struct ncreader* r = rp ? ncreader_create(rp, &ro) : NULL; // takes ownership of rp
  if(r){
    int ev = 0;
    while(f.n && ev++ < 256){
      ncinput ni;
      memset(&ni, 0, sizeof(ni));
      uint8_t k = fz_u8(&f);
      if(k & 0x80){ // a synthesized key from the NCKEY_* range
        ni.id = PRETERUNICODEBASE + fz_u16(&f) % 1200;
      }else{        // a Unicode codepoint
        ni.id = fz_u32(&f) % 0x110000;
      }
      ni.modifiers = fz_u8(&f);
      ni.evtype = (ncintype_e)(k & 0x3);
      ni.y = (int8_t)fz_u8(&f); ni.x = (int8_t)fz_u8(&f);
      if(ni.id < 0x80){ ni.utf8[0] = (char)ni.id; }
      ncreader_offer_input(r, &ni);
      if((k & 0x1f) == 0){
        char* c = ncreader_contents(r); free(c);
        ncpile_render(root);
      }
    }
    char* contents = NULL;
    ncreader_destroy(r, &contents);
    free(contents);
  }
  ncplane_family_destroy(root);
  return 0;
}
