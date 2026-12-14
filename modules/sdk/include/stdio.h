#ifndef PIXEL_SDK_STDIO_H
#define PIXEL_SDK_STDIO_H
#include <stdarg.h>
#include <stddef.h>
#define EOF (-1)
#define SEEK_SET 0
#define SEEK_CUR 1
#define SEEK_END 2
#ifdef __cplusplus
extern "C" {
#endif
int snprintf(char *dst, size_t cap, const char *fmt, ...);
int vsnprintf(char *dst, size_t cap, const char *fmt, va_list ap);
int printf(const char *fmt, ...);
int sprintf(char *dst, const char *fmt, ...);
int sscanf(const char *src, const char *fmt, ...);
#ifdef __cplusplus
}
#endif
#endif
