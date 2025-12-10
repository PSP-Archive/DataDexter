/*
 * this program is gpl-v2
 * https://www.gnu.org/licenses/old-licenses/gpl-2.0.en.html
 * IF YOU PAID FOR THIS YOU'VE GOTTEN SCAMMED
 */

#ifndef MAIN_H
#define MAIN_H

#include <pspctrl.h>
#include <psptypes.h>

#define CHUNK (128 * 1024)
#define GB_DIV (1024.0 * 1024.0 * 1024.0)

#define COL_ORG 0xFF00A5FF
#define COL_RED 0xFF0000FF
#define COL_GRY 0xFF666666
#define COL_LGR 0xFF90EE90
#define COL_WHT 0xFFFFFFFF
#define COL_YLW 0xFF00FFFF

typedef struct {
  int size;
  int ok;
  int iskb;
  double ws;
  double rs;
} result;

#endif
