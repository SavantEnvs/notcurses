// Selection widgets: an ncselector and an ncmenu built from fuzz-derived item
// strings, then driven by fuzz-decoded ncinput events (keys, codepoints, mouse
// clicks with coordinates), with items added and removed between events.
// Reaches selector.c and menu.c layout and input handling.
#include "nc_fuzz_common.h"

#define NITEMS 6

static void fz_input(fz_t* f, ncinput* ni){
  memset(ni, 0, sizeof(*ni));
  uint8_t k = fz_u8(f);
  ni->id = (k & 0x80) ? PRETERUNICODEBASE + fz_u16(f) % 1200 : fz_u8(f);
  ni->evtype = (ncintype_e)(k & 0x3);
  ni->modifiers = fz_u8(f);
  ni->y = (int8_t)fz_u8(f);
  ni->x = (int8_t)fz_u8(f);
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size){
  struct notcurses* nc = nc_fuzz_ctx();
  fz_t f = { data, size };
  struct ncplane* root = nc_fuzz_pile(nc, 30, 80, 0);
  if(!root) return 0;
  char* strs[2 * NITEMS + 3];
  for(int i = 0 ; i < 2 * NITEMS + 3 ; ++i) strs[i] = fz_str(&f, 40);
  unsigned nitems = 1 + fz_u8(&f) % NITEMS;
  struct ncselector_item sitems[NITEMS + 1];
  for(unsigned i = 0 ; i < nitems ; ++i){ sitems[i].option = strs[2 * i]; sitems[i].desc = strs[2 * i + 1]; }
  sitems[nitems].option = NULL; sitems[nitems].desc = NULL;
  ncselector_options so = {
    .title = (fz_u8(&f) & 1) ? strs[2 * NITEMS] : NULL,
    .secondary = strs[2 * NITEMS + 1], .footer = strs[2 * NITEMS + 2],
    .items = sitems, .defidx = fz_u8(&f) % nitems, .maxdisplay = fz_u8(&f) % 8,
    .boxchannels = fz_u64(&f),
  };
  ncplane_options sp = { .rows = 1 + fz_u8(&f) % 20, .cols = 1 + fz_u8(&f) % 60, .y = 1 };
  struct ncplane* splane = ncplane_create(root, &sp);
  struct ncselector* sel = splane ? ncselector_create(splane, &so) : NULL;

  struct ncmenu_item mitems[NITEMS];
  for(unsigned i = 0 ; i < nitems ; ++i){
    memset(&mitems[i], 0, sizeof(mitems[i]));
    mitems[i].desc = (i % 3 == 2) ? NULL : strs[2 * i + 1]; // NULL is a separator
    mitems[i].shortcut.id = fz_u8(&f);
  }
  // Section names: control bytes become '?'. A section name the header line
  // cannot print (e.g. a newline on the fixed one-row header plane) makes
  // write_header fail inside ncmenu_create, whose error path then frees the
  // sections twice (upstream use-after-free in free_menu_sections, menu.c:75,
  // after ncplane_destroy already ran the widget destructor). Every input that
  // took that path crashed at once, the stored corpus filled with them, and
  // Mayhem's -runs=5 sanity probe failed. Item descriptions keep raw bytes.
  char* names[2];
  for(int s = 0 ; s < 2 ; ++s){
    names[s] = strdup(strs[s]);
    for(char* c = names[s] ; *c ; ++c){
      if((unsigned char)*c < 0x20 || *c == 0x7f) *c = '?';
    }
  }
  struct ncmenu_section sections[2];
  memset(sections, 0, sizeof(sections));
  sections[0].name = names[0]; sections[0].itemcount = (int)nitems; sections[0].items = mitems;
  sections[1].name = names[1]; sections[1].itemcount = 1; sections[1].items = mitems;
  sections[0].shortcut.id = fz_u8(&f);
  ncmenu_options mo = { .sections = sections, .sectioncount = 1 + (fz_u8(&f) & 1), .flags = fz_u8(&f) & 3 };
  ncplane_options mp = { .rows = 30, .cols = 80 };
  struct ncplane* mplane = ncplane_create(root, &mp);
  struct ncmenu* menu = mplane ? ncmenu_create(mplane, &mo) : NULL;

  int ev = 0;
  while(f.n && ev++ < 128){
    uint8_t which = fz_u8(&f);
    ncinput ni;
    fz_input(&f, &ni);
    if(sel && (which & 1)){
      ncselector_offer_input(sel, &ni);
      if((which & 0x0e) == 0x02){
        struct ncselector_item it = { strs[(which >> 4) % (2 * NITEMS)], strs[2 * NITEMS] };
        ncselector_additem(sel, &it);
      }else if((which & 0x0e) == 0x04){
        ncselector_delitem(sel, strs[2 * ((which >> 4) % NITEMS)]);
      }
    }else if(menu){
      ncmenu_offer_input(menu, &ni);
    }
    if((which & 0xf0) == 0xf0) ncpile_render(root);
  }
  ncpile_render(root);
  // The selection is not taken back from ncselector_destroy: ncselector_delitem
  // does not keep the selected index in range (deleting an item before the
  // selected last one, or the only item), so ncselector_destroy(sel, &item)
  // hands back an option it also frees (upstream double free, selector.c:434).
  // That crash took ~90% of all inputs and kept the fuzzer from going deeper.
  if(sel) ncselector_destroy(sel, NULL);
  if(menu) ncmenu_destroy(menu);
  // a widget that failed to build may or may not have destroyed its plane;
  // whatever is still bound to the root goes with it
  ncplane_family_destroy(root);
  for(int i = 0 ; i < 2 * NITEMS + 3 ; ++i) free(strs[i]);
  free(names[0]); free(names[1]);
  return 0;
}
