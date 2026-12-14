#ifndef PIXEL_SDK_CTYPE_H
#define PIXEL_SDK_CTYPE_H
static inline int islower(int c) { return c >= 'a' && c <= 'z'; }
static inline int toupper(int c) { return islower(c) ? c - ('a' - 'A') : c; }
#endif
